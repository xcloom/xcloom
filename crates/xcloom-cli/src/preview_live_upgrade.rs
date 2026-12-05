//! Full-OTA rebuild & `/v1/preview/needs-full-ota` repackaging and `.dev` `--source-tags`
//! shadow staging for `xcloom preview` / `xcloom preview --live`.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use xcloom_branches::{
    build_switch_branch_command, find_switch_branch_ack, normalize_lc_uuid,
    stage_swift_with_dev_source_tags, SwitchBranchSpec, SwitchGear, ACK_KIND_BRANCH_NEEDS_FULL_OTA,
};
use xcloom_sim::{EdgeTunnelHostClient, TunnelPayloadKind};
use xcloom_worker::{run_local_pipeline, LocalBuildEngine, LocalBuildOptions};

use crate::preview_live::LiveDeviceGate;

const MAX_UPGRADE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const FULL_OTA_ENDPOINT_TIMEOUT: Duration = Duration::from_secs(120);

/// Directories skipped while staging a shadow copy of a repository for `--source-tags`.
const SKIP_STAGE_DIRS: &[&str] = &[
    ".git",
    ".xcloom",
    "DerivedData",
    ".build",
    "target",
    ".swiftpm",
];

/// Heavy read-only dependency trees symlinked instead of copied into the `--source-tags` stage.
const SYMLINK_DEP_DIRS: &[&str] = &["Pods", "Carthage", "node_modules", "vendor", ".cocoapods"];

/// Summary of staging a repository into a shadow directory with `XCLoomSourceTag` SwiftUI metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SourceTaggedRepoStage {
    pub(crate) staged_repo_dir: PathBuf,
    pub(crate) swift_files_scanned: usize,
    pub(crate) swift_files_tagged: usize,
    pub(crate) tagged_sites: usize,
}

fn path_is_inside(candidate: &Path, ancestor: &Path) -> bool {
    candidate == ancestor || candidate.starts_with(ancestor)
}

fn rel_posix_string(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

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

fn stage_repo_dir_walk(
    src_root: &Path,
    src_cur: &Path,
    dst_cur: &Path,
    skip_exact_dir: Option<&Path>,
    stats: &mut SourceTaggedRepoStage,
) -> Result<()> {
    fs::create_dir_all(dst_cur).with_context(|| format!("creating {}", dst_cur.display()))?;
    for entry in fs::read_dir(src_cur).with_context(|| format!("reading {}", src_cur.display()))? {
        let entry = entry?;
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        let src_path = entry.path();
        if let Some(skip) = skip_exact_dir
            && path_is_inside(&src_path, skip)
        {
            continue;
        }
        let dst_path = dst_cur.join(&name_os);
        let meta = fs::symlink_metadata(&src_path)
            .with_context(|| format!("stat {}", src_path.display()))?;

        if meta.file_type().is_symlink() {
            let target = fs::read_link(&src_path)?;
            if dst_path.exists() || fs::symlink_metadata(&dst_path).is_ok() {
                let _ = fs::remove_file(&dst_path);
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&target, &dst_path).with_context(|| {
                    format!("symlinking {} -> {}", dst_path.display(), target.display())
                })?;
            }
            #[cfg(not(unix))]
            {
                let _ = target;
            }
            continue;
        }

        if meta.is_dir() {
            if SKIP_STAGE_DIRS.contains(&name.as_ref()) {
                continue;
            }
            if SYMLINK_DEP_DIRS.contains(&name.as_ref()) {
                #[cfg(unix)]
                {
                    if dst_path.exists() || fs::symlink_metadata(&dst_path).is_ok() {
                        let _ = fs::remove_file(&dst_path);
                    }
                    std::os::unix::fs::symlink(&src_path, &dst_path).with_context(|| {
                        format!(
                            "symlinking dependency dir {} -> {}",
                            dst_path.display(),
                            src_path.display()
                        )
                    })?;
                    continue;
                }
                #[cfg(not(unix))]
                {
                    copy_dir_recursive_plain(&src_path, &dst_path)?;
                    continue;
                }
            }
            stage_repo_dir_walk(src_root, &src_path, &dst_path, skip_exact_dir, stats)?;
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        let is_swift = src_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("swift"));
        if is_swift {
            let rel = src_path
                .strip_prefix(src_root)
                .unwrap_or(src_path.as_path());
            let hint = rel_posix_string(rel);
            let rewritten = stage_swift_with_dev_source_tags(
                &src_path,
                &dst_path,
                (!hint.is_empty()).then_some(hint.as_str()),
            )?;
            stats.swift_files_scanned += 1;
            if rewritten.rewritten_count > 0 {
                stats.swift_files_tagged += 1;
                stats.tagged_sites += rewritten.tagged_sites.len();
            }
        } else {
            fs::copy(&src_path, &dst_path).with_context(|| {
                format!("copying {} to {}", src_path.display(), dst_path.display())
            })?;
        }
    }
    Ok(())
}

/// Stage a repository into a separate shadow directory with `XCLoomSourceTag` (`#fileID:#line`)
/// SwiftUI body instrumentation, never modifying any file inside `repo_dir`.
pub(crate) fn stage_repo_with_dev_source_tags(
    repo_dir: &Path,
    stage_dir: &Path,
) -> Result<SourceTaggedRepoStage> {
    let repo_canon = fs::canonicalize(repo_dir)
        .with_context(|| format!("canonicalizing repo {}", repo_dir.display()))?;
    if stage_dir == repo_canon || stage_dir == repo_dir {
        bail!(
            "refusing to stage --source-tags in place over repo {}",
            repo_canon.display()
        );
    }
    if stage_dir.exists() {
        fs::remove_dir_all(stage_dir)
            .with_context(|| format!("clearing previous stage dir {}", stage_dir.display()))?;
    }
    fs::create_dir_all(stage_dir)
        .with_context(|| format!("creating source-tags stage dir {}", stage_dir.display()))?;
    let stage_canon = fs::canonicalize(stage_dir)
        .with_context(|| format!("canonicalizing stage dir {}", stage_dir.display()))?;
    if stage_canon == repo_canon || path_is_inside(&repo_canon, &stage_canon) {
        bail!(
            "stage dir {} must not match or enclose repo {}",
            stage_canon.display(),
            repo_canon.display()
        );
    }
    let skip_nested_stage =
        path_is_inside(&stage_canon, &repo_canon).then_some(stage_canon.as_path());
    let mut stats = SourceTaggedRepoStage {
        staged_repo_dir: stage_canon.clone(),
        swift_files_scanned: 0,
        swift_files_tagged: 0,
        tagged_sites: 0,
    };
    stage_repo_dir_walk(
        &repo_canon,
        &repo_canon,
        &stage_canon,
        skip_nested_stage,
        &mut stats,
    )?;
    Ok(stats)
}

/// Re-stage one modified `.swift` file from the user's real repo into the `--source-tags` shadow
/// repo so `--live` hot-reload compiles the tagged copy without modifying user sources.
pub(crate) fn stage_single_swift_file_for_live(
    repo_root: &Path,
    staged_root: &Path,
    abs_swift_path: &Path,
) -> Result<PathBuf> {
    let repo_canon = fs::canonicalize(repo_root)
        .with_context(|| format!("canonicalizing repo {}", repo_root.display()))?;
    let file_canon = fs::canonicalize(abs_swift_path).with_context(|| {
        format!(
            "canonicalizing changed Swift file {}",
            abs_swift_path.display()
        )
    })?;
    let rel = file_canon.strip_prefix(&repo_canon).map_err(|_| {
        anyhow!(
            "changed Swift file {} is outside repo root {}",
            file_canon.display(),
            repo_canon.display()
        )
    })?;
    let staged_dst = staged_root.join(rel);
    let hint = rel_posix_string(rel);
    let _ = stage_swift_with_dev_source_tags(
        &file_canon,
        &staged_dst,
        (!hint.is_empty()).then_some(hint.as_str()),
    )?;
    Ok(staged_dst)
}

/// Extract the primary Mach-O `LC_UUID` from an `.app` bundle's main executable, preferring
/// `arm64`/`arm64e` slices when present.
pub(crate) fn extract_app_bundle_lc_uuid(app_dir: &Path) -> Option<String> {
    let exec = crate::preview_live::symbols::resolve_app_bundle_executable(app_dir).ok()?;
    let uuids = xcloom_core::macho::parse_macho_uuids(&exec).ok()?;
    let chosen = uuids
        .iter()
        .find(|u| u.arch == "arm64" || u.arch == "arm64e")
        .or_else(|| uuids.iter().next())?;
    normalize_lc_uuid(&chosen.uuid).ok()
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
    pub(crate) device_notified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) device_notify_error: Option<String>,
}

/// Parameters needed to rebuild the `.app` from source when a structural edit cannot be hot-patched.
#[derive(Debug, Clone)]
pub(crate) struct PreviewRebuildSpec {
    pub(crate) repo_dir: PathBuf,
    pub(crate) staged_source_tags_dir: Option<PathBuf>,
    pub(crate) scheme: Option<String>,
    pub(crate) team_id: String,
    pub(crate) adhoc_inspect: bool,
    pub(crate) quiet: bool,
}

/// Configuration binding `PreviewHotTunnelBackend` to the local preview hub's
/// `POST /v1/preview/needs-full-ota` control endpoint.
#[derive(Debug, Clone)]
pub(crate) struct LiveFullOtaUpgradeConfig {
    pub(crate) upgrade_url: String,
    pub(crate) upgrade_token: String,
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
        let err_code = body["error"].as_str().unwrap_or("unknown_error");
        bail!(
            "/v1/preview/needs-full-ota failed (HTTP {}): {}",
            status.as_u16(),
            err_code
        );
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
        device_notified: false,
        device_notify_error: None,
    })
}

/// Rebuild the iOS `.app` from source (if configured), refresh the registered target bundle, and
/// invoke `POST /v1/preview/needs-full-ota` to re-sign and publish a fresh single-claim OTA slot.
pub(crate) async fn rebuild_and_trigger_full_ota(
    cfg: &LiveFullOtaUpgradeConfig,
    trigger_reason: &str,
) -> Result<FullOtaUpgradeReceipt> {
    if let Some(ref spec) = cfg.rebuild_spec {
        let build_repo = if let Some(ref staged_dir) = spec.staged_source_tags_dir {
            let staged = stage_repo_with_dev_source_tags(&spec.repo_dir, staged_dir)
                .context("re-staging --source-tags repository before full OTA rebuild")?;
            staged.staged_repo_dir
        } else {
            spec.repo_dir.clone()
        };
        let extra_xcode_args = vec![
            "OTHER_SWIFT_FLAGS=$(inherited) -Xfrontend -enable-implicit-dynamic -Xfrontend -enable-private-imports".to_string(),
            "OTHER_LDFLAGS=$(inherited) -Wl,-interposable".to_string(),
        ];
        let built = run_local_pipeline(LocalBuildOptions {
            repo_dir: build_repo,
            mode: "build".to_string(),
            scheme: spec.scheme.clone().unwrap_or_default(),
            platform: "ios".to_string(),
            team_id: spec.team_id.clone(),
            engine: LocalBuildEngine::Auto,
            adhoc_inspect: spec.adhoc_inspect,
            quiet: spec.quiet,
            extra_xcode_args,
            ..Default::default()
        })
        .await
        .context("rebuilding iOS .app for full .dev OTA upgrade")?;
        let rebuilt_app = built["app_path"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("full OTA rebuild succeeded without returning an app_path"))?;
        sync_rebuilt_app_bundle(&rebuilt_app, &cfg.registered_app_path)?;
    } else if !cfg.allow_repackage_without_rebuild {
        bail!(
            "live preview was started from a prebuilt --target; cannot rebuild from source automatically ({trigger_reason}) — rerun `xcloom preview --live --repo <path>` without `--target`"
        );
    }

    let mut receipt = call_needs_full_ota_endpoint(
        &cfg.upgrade_url,
        &cfg.upgrade_token,
        Some(&cfg.target_id),
        cfg.branch_id.as_deref(),
        trigger_reason,
    )
    .await?;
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
    fn stage_repo_with_dev_source_tags_tags_swiftui_views_without_touching_source_repo() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        let app_dir = repo.join("App");
        let pods_dir = repo.join("Pods");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&pods_dir).unwrap();

        let original_swift = "import SwiftUI\n\nstruct CheckoutView: View {\n    var body: some View {\n        Text(\"Pay\")\n    }\n}\n";
        let swift_file = app_dir.join("CheckoutView.swift");
        fs::write(&swift_file, original_swift).unwrap();
        fs::write(app_dir.join("Info.plist"), "<plist/>").unwrap();
        fs::write(pods_dir.join("Pod.swift"), "struct Pod {}\n").unwrap();

        let stage_dir = td.path().join("staged");
        let staged = stage_repo_with_dev_source_tags(&repo, &stage_dir).unwrap();
        assert_eq!(staged.swift_files_scanned, 1);
        assert_eq!(staged.swift_files_tagged, 1);
        assert_eq!(staged.tagged_sites, 1);

        // User's original repository must remain byte-for-byte untouched.
        assert_eq!(fs::read_to_string(&swift_file).unwrap(), original_swift);

        // Staged Swift file must have XCLoomSourceTag referencing repo-relative path + AnyView.
        let staged_swift =
            fs::read_to_string(staged.staged_repo_dir.join("App/CheckoutView.swift")).unwrap();
        assert!(staged_swift.contains("var body: AnyView"));
        assert!(staged_swift.contains("XCLoomSourceTag.attach("));
        assert!(staged_swift.contains("file: \"App/CheckoutView.swift\""));
        assert!(staged_swift.contains("view: \"CheckoutView\""));
        assert!(staged.staged_repo_dir.join("App/Info.plist").is_file());

        // Incremental single-file re-stage for `--live` hot-reload preserves the exact same hint.
        let updated = "import SwiftUI\n\nstruct CheckoutView: View {\n    var body: some View {\n        Text(\"Pay Now\")\n    }\n}\n";
        fs::write(&swift_file, updated).unwrap();
        let restaged_path =
            stage_single_swift_file_for_live(&repo, &staged.staged_repo_dir, &swift_file).unwrap();
        let restaged_src = fs::read_to_string(&restaged_path).unwrap();
        assert!(restaged_src.contains("Text(\"Pay Now\")"));
        assert!(restaged_src.contains("file: \"App/CheckoutView.swift\""));
        assert_eq!(fs::read_to_string(&swift_file).unwrap(), updated);
    }

    #[test]
    fn stage_repo_with_dev_source_tags_refuses_in_place_staging() {
        let td = tempfile::tempdir().unwrap();
        let err = stage_repo_with_dev_source_tags(td.path(), td.path()).unwrap_err();
        assert!(format!("{err:#}").contains("refusing to stage --source-tags in place"));
    }
}
