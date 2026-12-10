//! Full-OTA rebuild & `/v1/preview/needs-full-ota` repackaging for `xcloom preview --live`.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use xcloom_branches::{
    build_switch_branch_command, find_switch_branch_ack, SwitchBranchSpec, SwitchGear,
    ACK_KIND_BRANCH_NEEDS_FULL_OTA,
};
use xcloom_sim::{EdgeTunnelHostClient, TunnelPayloadKind};
use xcloom_worker::{run_local_pipeline, LocalBuildEngine, LocalBuildOptions};

use crate::preview_live::LiveDeviceGate;
use xcloom_pack::live_preview::full_ota::OtaFailPhase;

const MAX_UPGRADE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const FULL_OTA_ENDPOINT_TIMEOUT: Duration = Duration::from_secs(120);

fn copy_dir_recursive_plain(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).with_context(|| format!("creating {}", dst.display()))?;
    for entry in fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            let link_target = fs::read_link(&src_path)?;
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&link_target, &dst_path)?;
            }
            #[cfg(not(unix))]
            {
                let _ = link_target;
                if src_path.is_dir() {
                    copy_dir_recursive_plain(&src_path, &dst_path)?;
                } else {
                    fs::copy(&src_path, &dst_path)?;
                }
            }
        } else if meta.is_dir() {
            copy_dir_recursive_plain(&src_path, &dst_path)?;
        } else if meta.is_file() {
            fs::copy(&src_path, &dst_path).with_context(|| {
                format!("copying {} to {}", src_path.display(), dst_path.display())
            })?;
        }
    }
    Ok(())
}

/// Extract the canonical Mach-O `LC_UUID` from an `.app` bundle's active code image
/// (`SingleBinary`, Xcode `<Exec>.debug.dylib`, or `XcloomTwoLayer`), preferring `arm64`/`arm64e`.
pub(crate) fn extract_app_bundle_lc_uuid(app_dir: &Path) -> Option<String> {
    xcloom_core::macho::resolve_app_code_uuid(app_dir)
        .ok()
        .map(|id| id.code_uuid)
}

/// Structured receipt emitted whenever `preview --live` rebuilds and repackages a fresh `.dev` OTA
/// via `POST /v1/preview/needs-full-ota` after a non-Swift, deleted-Swift, or structural change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FullOtaUpgradeReceipt {
    pub(crate) trigger_reason: String,
    pub(crate) bundle_id: String,
    pub(crate) install_url: String,
    pub(crate) manifest_url: String,
    pub(crate) itms_services_url: String,
    pub(crate) qr_utf8: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) qr_svg_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) qr_png_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target_host_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target_bundle_build_id: Option<String>,
    pub(crate) device_notified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) device_notify_error: Option<String>,
}

/// Parameters needed to rebuild the `.app` from source when a structural edit cannot be hot-patched.
#[derive(Debug, Clone)]
pub(crate) struct PreviewRebuildSpec {
    pub(crate) repo_dir: PathBuf,
    pub(crate) source_tags: bool,
    pub(crate) dev_layout: xcloom_direct::DevLayout,
    pub(crate) scheme: Option<String>,
    pub(crate) team_id: String,
    pub(crate) adhoc_inspect: bool,
    pub(crate) quiet: bool,
}

/// Where a full `.dev` OTA upgrade is published.
#[derive(Debug, Clone)]
pub(crate) enum FullOtaTarget {
    /// The local preview hub's `POST /v1/preview/needs-full-ota` (Cloudflare tunnel mode).
    LocalHub {
        upgrade_url: String,
        upgrade_token: String,
    },
    /// Re-sign here and upload to the relay under a new OTA link (relay mode).
    Relay(std::sync::Arc<crate::preview_cli::RelayFullOta>),
}

/// How `PreviewHotTunnelBackend` publishes a full `.dev` OTA upgrade when an edit cannot be
/// hot-patched.
#[derive(Debug, Clone)]
pub(crate) struct LiveFullOtaUpgradeConfig {
    pub(crate) target: FullOtaTarget,
    pub(crate) registered_app_path: PathBuf,
    pub(crate) target_id: String,
    pub(crate) branch_id: Option<String>,
    pub(crate) rebuild_spec: Option<PreviewRebuildSpec>,
    /// Test-only escape hatch allowing repackaging an already-updated `registered_app_path`
    /// without invoking `run_local_pipeline`. Always `false` in production CLI paths.
    pub(crate) allow_repackage_without_rebuild: bool,
}

fn sync_rebuilt_app_bundle(src_app: &Path, dst_app: &Path) -> Result<()> {
    let src_canon = fs::canonicalize(src_app)
        .with_context(|| format!("canonicalizing rebuilt app {}", src_app.display()))?;
    if let Ok(dst_canon) = fs::canonicalize(dst_app)
        && src_canon == dst_canon
    {
        return Ok(());
    }
    let parent = dst_app
        .parent()
        .ok_or_else(|| anyhow!("registered app path {} has no parent", dst_app.display()))?;
    fs::create_dir_all(parent)?;
    let tmp_name = format!(
        ".xcloom-rebuilt-{}-{}",
        std::process::id(),
        dst_app
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("App.app")
    );
    let tmp_dir = parent.join(&tmp_name);
    if tmp_dir.exists() {
        fs::remove_dir_all(&tmp_dir)?;
    }
    copy_dir_recursive_plain(&src_canon, &tmp_dir)?;
    let backup = parent.join(format!("{tmp_name}.old"));
    if backup.exists() {
        let _ = fs::remove_dir_all(&backup);
    }
    if dst_app.exists() {
        fs::rename(dst_app, &backup)
            .with_context(|| format!("staging old bundle {}", dst_app.display()))?;
    }
    if let Err(err) = fs::rename(&tmp_dir, dst_app) {
        if backup.exists() {
            let _ = fs::rename(&backup, dst_app);
        }
        return Err(err).with_context(|| {
            format!(
                "replacing registered app bundle {} with rebuilt output",
                dst_app.display()
            )
        });
    }
    if backup.exists() {
        let _ = fs::remove_dir_all(&backup);
    }
    Ok(())
}

/// The error for a refused `POST /v1/preview/needs-full-ota`: the code, then the hub's `detail`
/// (the entitlement gate's `code: reason` and impact table, without host paths) when it sent one.
/// Pure.
pub(crate) fn needs_full_ota_failure(status: u16, body: &Value) -> String {
    let code = body["error"].as_str().unwrap_or("unknown_error");
    match body["detail"]
        .as_str()
        .map(str::trim)
        .filter(|d| !d.is_empty())
    {
        Some(detail) => {
            format!("/v1/preview/needs-full-ota failed (HTTP {status}): {code}: {detail}")
        }
        None => format!("/v1/preview/needs-full-ota failed (HTTP {status}): {code}"),
    }
}

/// Call the local preview hub's `POST /v1/preview/needs-full-ota` endpoint with Bearer auth and
/// parse the rotated single-claim OTA manifest URL, install page URL, and QR artifacts.
pub(crate) async fn call_needs_full_ota_endpoint(
    upgrade_url: &str,
    upgrade_token: &str,
    target_id: Option<&str>,
    branch_id: Option<&str>,
    trigger_reason: &str,
) -> Result<FullOtaUpgradeReceipt> {
    let url = upgrade_url.trim();
    if !(url.starts_with("http://127.0.0.1:")
        || url.starts_with("http://[::1]:")
        || url.starts_with("https://"))
    {
        bail!("invalid needs-full-ota endpoint URL '{url}'");
    }
    if upgrade_token.trim().is_empty() {
        bail!("needs-full-ota upgrade_token is empty");
    }
    let client = crate::ota_cli::no_redirect_http_client(FULL_OTA_ENDPOINT_TIMEOUT)
        .context("building HTTP client for /v1/preview/needs-full-ota")?;
    let mut payload = serde_json::Map::new();
    if let Some(tid) = target_id.map(str::trim).filter(|s| !s.is_empty()) {
        payload.insert("target_id".to_string(), json!(tid));
    }
    if let Some(bid) = branch_id.map(str::trim).filter(|s| !s.is_empty()) {
        payload.insert("branch_id".to_string(), json!(bid));
    }
    let resp = client
        .post(url)
        .timeout(FULL_OTA_ENDPOINT_TIMEOUT)
        .bearer_auth(upgrade_token.trim())
        .json(&Value::Object(payload))
        .send()
        .await
        .with_context(|| format!("calling {url}"))?;
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .with_context(|| format!("reading response from {url}"))?;
    if bytes.len() > MAX_UPGRADE_RESPONSE_BYTES {
        bail!(
            "/v1/preview/needs-full-ota response exceeded {} bytes",
            MAX_UPGRADE_RESPONSE_BYTES
        );
    }
    let body: Value = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "parsing JSON response from {url} (HTTP {}): {}",
            status.as_u16(),
            String::from_utf8_lossy(&bytes)
        )
    })?;
    if !status.is_success() || body["ok"] != json!(true) {
        bail!("{}", needs_full_ota_failure(status.as_u16(), &body));
    }
    let install_url = body["install_url"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("/v1/preview/needs-full-ota response missing install_url"))?
        .to_string();
    let manifest_url = body["manifest_url"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("/v1/preview/needs-full-ota response missing manifest_url"))?
        .to_string();
    let itms_services_url = body["itms_services_url"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("/v1/preview/needs-full-ota response missing itms_services_url"))?
        .to_string();
    let bundle_id = body["bundle_id"].as_str().unwrap_or("").to_string();
    let qr_utf8 = body["qr_utf8"].as_str().unwrap_or("").to_string();
    let qr_svg_path = body["qr_svg_path"].as_str().map(PathBuf::from);
    let qr_png_path = body["qr_png_path"].as_str().map(PathBuf::from);
    let target_host_uuid = body["target_host_uuid"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(String::from);
    let target_bundle_build_id = body["target_bundle_build_id"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(String::from);
    Ok(FullOtaUpgradeReceipt {
        trigger_reason: trigger_reason.to_string(),
        bundle_id,
        install_url,
        manifest_url,
        itms_services_url,
        qr_utf8,
        qr_svg_path,
        qr_png_path,
        target_host_uuid,
        target_bundle_build_id,
        device_notified: false,
        device_notify_error: None,
    })
}

/// The stage a full `.dev` upgrade failed at, attached to its error as context.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FullOtaStage(pub(crate) OtaFailPhase);

impl std::fmt::Display for FullOtaStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            OtaFailPhase::Build => f.write_str("rebuilding the .dev app"),
            OtaFailPhase::Publish => f.write_str("publishing the rebuilt .dev app"),
            OtaFailPhase::Notify => f.write_str("prompting the device to install"),
            OtaFailPhase::InstallTimeout => f.write_str("waiting for the install"),
        }
    }
}

/// The stage a [`rebuild_and_trigger_full_ota`] error happened in.
pub(crate) fn failed_phase(err: &anyhow::Error) -> OtaFailPhase {
    err.downcast_ref::<FullOtaStage>()
        .map_or(OtaFailPhase::Build, |s| s.0)
}

/// Rebuild the iOS `.app` from source (if configured), refresh the registered target bundle, and
/// re-sign and publish it: through the local hub's `POST /v1/preview/needs-full-ota` (a fresh
/// single-claim OTA slot), or straight to the relay under a new OTA link. Errors carry a
/// [`FullOtaStage`].
pub(crate) async fn rebuild_and_trigger_full_ota(
    cfg: &LiveFullOtaUpgradeConfig,
    trigger_reason: &str,
) -> Result<FullOtaUpgradeReceipt> {
    rebuild_for_full_ota(cfg, trigger_reason)
        .await
        .context(FullOtaStage(OtaFailPhase::Build))?;
    publish_full_ota(cfg, trigger_reason)
        .await
        .context(FullOtaStage(OtaFailPhase::Publish))
}

pub(crate) fn build_full_ota_rebuild_options(spec: &PreviewRebuildSpec) -> LocalBuildOptions {
    let mut extra_xcode_args = Vec::new();
    if spec.dev_layout == xcloom_direct::DevLayout::SingleBinary {
        extra_xcode_args.push("ENABLE_DEBUG_DYLIB=NO".to_string());
    }
    extra_xcode_args.push(
        "OTHER_SWIFT_FLAGS=$(inherited) -Xfrontend -enable-implicit-dynamic -Xfrontend -enable-private-imports".to_string(),
    );
    extra_xcode_args.push("OTHER_LDFLAGS=$(inherited) -Wl,-interposable".to_string());
    LocalBuildOptions {
        repo_dir: spec.repo_dir.clone(),
        mode: "build".to_string(),
        scheme: spec.scheme.clone().unwrap_or_default(),
        platform: "ios".to_string(),
        team_id: spec.team_id.clone(),
        engine: LocalBuildEngine::Auto,
        adhoc_inspect: spec.adhoc_inspect,
        suppress_adhoc_inspect_warning: spec.adhoc_inspect,
        quiet: spec.quiet,
        hot_ready: true,
        source_tags: spec.source_tags,
        dev_layout: spec.dev_layout,
        extra_xcode_args,
        ..Default::default()
    }
}

async fn rebuild_for_full_ota(cfg: &LiveFullOtaUpgradeConfig, trigger_reason: &str) -> Result<()> {
    if let Some(ref spec) = cfg.rebuild_spec {
        let built = run_local_pipeline(build_full_ota_rebuild_options(spec))
            .await
            .map_err(crate::build_flow::build_failure_error)
            .context("rebuilding iOS .app for full .dev OTA upgrade")?;
        let rebuilt_app = crate::preview_cli::extract_preview_built_app_path(&built)
            .context("rebuilding iOS .app for full .dev OTA upgrade")?;
        sync_rebuilt_app_bundle(&rebuilt_app, &cfg.registered_app_path)?;
    } else if !cfg.allow_repackage_without_rebuild {
        bail!(
            "live preview was started from a prebuilt --target; cannot rebuild from source automatically ({trigger_reason}); rerun `xcloom preview --live --repo <path>` without `--target`"
        );
    }
    Ok(())
}

async fn publish_full_ota(
    cfg: &LiveFullOtaUpgradeConfig,
    trigger_reason: &str,
) -> Result<FullOtaUpgradeReceipt> {
    let mut receipt = match &cfg.target {
        FullOtaTarget::LocalHub {
            upgrade_url,
            upgrade_token,
        } => {
            call_needs_full_ota_endpoint(
                upgrade_url,
                upgrade_token,
                Some(&cfg.target_id),
                cfg.branch_id.as_deref(),
                trigger_reason,
            )
            .await?
        }
        FullOtaTarget::Relay(relay) => {
            crate::preview_cli::republish_full_ota_to_relay(
                relay.clone(),
                Some(cfg.target_id.clone()),
                cfg.branch_id.clone(),
                trigger_reason,
            )
            .await?
        }
    };
    if receipt.target_host_uuid.is_none() {
        receipt.target_host_uuid = extract_app_bundle_lc_uuid(&cfg.registered_app_path);
    }
    Ok(receipt)
}

/// If a physical iPhone is already paired and approved on the tunnel, send an encrypted
/// `switch_branch` (`gear: incremental_ota`) control payload carrying the fresh OTA manifest URL
/// and rebuilt binary `LC_UUID` so the app opens `itms-services://` immediately.
pub(crate) async fn notify_paired_device_full_ota(
    tunnel_client: &mut EdgeTunnelHostClient,
    gate: &mut LiveDeviceGate,
    receipt: &mut FullOtaUpgradeReceipt,
    ack_timeout: Duration,
) {
    if !tunnel_client.is_paired() {
        return;
    }
    let Some(ref target_uuid) = receipt.target_host_uuid else {
        receipt.device_notify_error = Some(
            "repackaged binary has no Mach-O LC_UUID; scan the new QR or open install_url on the device"
                .to_string(),
        );
        return;
    };
    let res: Result<()> = async {
        let device_pub = tunnel_client
            .device_pubkey_x963_b64()
            .map(str::to_string)
            .context("paired tunnel missing device key")?;
        crate::tunnel_cli::approve_room_device(
            &gate.state_paths,
            &gate.room_id,
            &device_pub,
            gate.accept_device.as_deref(),
            &crate::tunnel_cli::pairing::tty_confirm_device,
        )
        .await?;
        let rotated_to = crate::tunnel_cli::rotation::rotate_room_if_due(
            &gate.state_paths,
            &gate.room_id,
            tunnel_client,
        )
        .await?
        .map(|r| r.pair_payload.room_id);
        if let Some(new_rid) = rotated_to {
            if let Some(ref tracker) = gate.active_room_id
                && let Ok(mut g) = tracker.lock()
            {
                *g = new_rid.clone();
            }
            gate.room_id = new_rid;
        }
        let active_room_id = gate.room_id.clone();
        let generation = crate::tunnel_cli::sync_attached_tunnel_room_state_at(
            &gate.state_paths.rooms_dir,
            &gate.state_paths.active_file,
            &active_room_id,
            tunnel_client,
            true,
        )
        .await?
        .ok_or_else(|| anyhow!("no generation reserved for room {active_room_id}"))?;
        if let Some(sess) = tunnel_client.session_mut() {
            sess.set_tx_payload_generation(Some(generation));
        }
        let cmd = build_switch_branch_command(&SwitchBranchSpec {
            branch_id: format!("preview-ota-{generation}"),
            gear: SwitchGear::IncrementalOta {
                reasons: vec![receipt.trigger_reason.clone()],
                changed_types: Vec::new(),
            },
            generation: Some(generation),
            dylib: None,
            api_base_url: None,
            api_rewrite_hosts: Vec::new(),
            ota_manifest_url: Some(receipt.manifest_url.clone()),
            agent_session_id: None,
            target_host_uuid: Some(target_uuid.clone()),
        })?;
        let payload_bytes = serde_json::to_vec(&cmd)?;
        // Disable built-in ack waiting during push_payload_bytes: Swift's `incremental_ota` handler
        // replies with `{"ok": false, "kind": "branch_needs_full_ota", "needs_full_ota": true}`,
        // which `wait_for_device_ack` would reject on `!ack.ok` (and would otherwise double-wait).
        let prev_ack_timeout = tunnel_client.ack_timeout();
        tunnel_client.set_ack_timeout(None);
        let push_res = tunnel_client
            .push_payload_bytes(TunnelPayloadKind::ControlJson, &payload_bytes)
            .await;
        tunnel_client.set_ack_timeout(prev_ack_timeout);
        let metrics = push_res?;
        let _ = crate::tunnel_cli::sync_attached_tunnel_room_state_at(
            &gate.state_paths.rooms_dir,
            &gate.state_paths.active_file,
            &active_room_id,
            tunnel_client,
            false,
        )
        .await;
        let ((_env_seq, bytes), _routed) =
            crate::preview_live::artifacts::wait_for_shared_inbox_ack_payload(
                &gate.state_paths,
                &active_room_id,
                tunnel_client,
                metrics.seq,
                ack_timeout,
                None,
            )
            .await
            .with_context(|| {
                format!(
                    "waiting for device full-OTA handoff receipt for seq {}",
                    metrics.seq
                )
            })?;
        match find_switch_branch_ack(&bytes, metrics.seq) {
            Some(ack) => {
                if ack.needs_full_ota || ack.kind == ACK_KIND_BRANCH_NEEDS_FULL_OTA || ack.ok {
                    Ok(())
                } else {
                    Err(anyhow!(
                        "device rejected full-OTA handoff (kind='{}'): {}",
                        ack.kind,
                        ack.error.as_deref().unwrap_or("unknown error")
                    ))
                }
            }
            None => Err(anyhow!(
                "device replied to full-OTA handoff seq {} with unrecognized receipt",
                metrics.seq
            )),
        }
    }
    .await;

    match res {
        Ok(()) => receipt.device_notified = true,
        Err(err) => receipt.device_notify_error = Some(format!("{err:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_ota_rebuild_options_use_real_repo_and_vfs_variant_without_mirroring() {
        let spec = PreviewRebuildSpec {
            repo_dir: PathBuf::from("/tmp/example-app"),
            source_tags: true,
            dev_layout: xcloom_direct::DevLayout::SingleBinary,
            scheme: Some("Demo".to_string()),
            team_id: "TEAM123".to_string(),
            adhoc_inspect: true,
            quiet: true,
        };
        let opts = build_full_ota_rebuild_options(&spec);
        assert_eq!(opts.repo_dir, PathBuf::from("/tmp/example-app"));
        assert!(opts.hot_ready);
        assert!(opts.source_tags);
        assert_eq!(opts.dev_layout, xcloom_direct::DevLayout::SingleBinary);
        assert!(opts
            .extra_xcode_args
            .iter()
            .any(|a| a == "ENABLE_DEBUG_DYLIB=NO"));
        assert_eq!(
            opts.effective_build_variant(),
            xcloom_direct::BuildVariant::preview(true, true)
        );

        let two_layer_spec = PreviewRebuildSpec {
            dev_layout: xcloom_direct::DevLayout::TwoLayer,
            ..spec
        };
        let two_layer_opts = build_full_ota_rebuild_options(&two_layer_spec);
        assert_eq!(
            two_layer_opts.dev_layout,
            xcloom_direct::DevLayout::TwoLayer
        );
        assert!(!two_layer_opts
            .extra_xcode_args
            .iter()
            .any(|a| a.starts_with("ENABLE_DEBUG_DYLIB=")));
        assert_eq!(
            two_layer_opts.effective_build_variant(),
            xcloom_direct::BuildVariant {
                source_tags: true,
                hot_ready: true,
                dev_layout: xcloom_direct::DevLayout::TwoLayer,
            }
        );
    }
}
