//! One `xcloom preview` run: prepare and sign the app, serve the hub and install link, keep the
//! tunnel room and host key, and fold the live loop's summary into the report.

use super::repackage::ensure_cached_ios_hot_runtime_dylibs;
use super::signing::{
    format_udid_unprovisioned_error, prepare_and_sign_preview_app, resolve_explicit_signing,
};
use super::source_app::{resolve_preview_prov_cache_dir, resolve_source_app};
use super::{
    build_preview_router_with_token, build_relay_ota_urls, build_single_claim_urls,
    create_private_dir_0700, generate_capability_token_hex, generate_pair_secret_hex, hub,
    publish_preview_bundle_to_relay, relay_pair, resolve_relay_upload_token,
    restrict_private_file_0600, validate_public_https_relay_url, write_private_file_0600,
    PreviewClaimSlot, PreviewHubState, PreviewOptions, PreviewResignContext, PreviewSigningBackend,
    DEFAULT_CAMERA_USAGE_DESC, DEFAULT_MIC_USAGE_DESC, PREVIEW_CLAIM_TTL,
};

use crate::ota_cli::{
    random_hex, register_mcp_active_service, McpActiveService, MCP_SERVICE_IDLE_TTL,
};
use crate::output::CliError;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use xcloom_core::edge_tunnel::CloudflaredTunnelHandle;
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_pack::ota::{
    check_device_installability, generate_ota_manifest_plist, EntitlementsPolicy, OtaArtifact,
    SideBySideOptions,
};
use xcloom_pack::zip_parallel::pack_directory_to_ipa_zip;
use xcloom_sign::{ProvisioningProfileMeta, SigningMaterial};
use xcloom_sim::EdgeTunnelHostClient;

/// Room state the live loop reads device approvals from: the user's tunnel state (where
/// `xcloom tunnel approve` writes) when the room was saved there, else the staging copy.
fn preview_room_state_paths(stage_root: &Path) -> crate::tunnel_cli::TunnelStatePaths {
    if !cfg!(test) && !xcloom_core::config::is_cargo_test_process() {
        crate::tunnel_cli::TunnelStatePaths::home()
    } else {
        let rooms_dir = stage_root.join("tunnel-rooms");
        crate::tunnel_cli::TunnelStatePaths {
            active_file: rooms_dir.join("active.json"),
            rooms_dir,
        }
    }
}

fn preview_local_room_cleanup_paths(stage_root: &Path) -> Vec<crate::tunnel_cli::TunnelStatePaths> {
    let rooms_dir = stage_root.join("tunnel-rooms");
    let mut out = vec![crate::tunnel_cli::TunnelStatePaths {
        active_file: rooms_dir.join("active.json"),
        rooms_dir,
    }];
    if !cfg!(test) && !xcloom_core::config::is_cargo_test_process() {
        out.push(crate::tunnel_cli::TunnelStatePaths::home());
    }
    out
}

/// RAII cleanup guard for an ephemeral local-hub preview room (`local_hub: true`): when the local
/// hub stops (normal exit, `--once`, failure limit, Ctrl-C, `cloudflared` death, or MCP background
/// task shutdown), remove both the initial and any R-5-rotated room from `active-tunnel.json` and
/// `tunnel-rooms/` so subsequent CLI commands never target a dead local hub.
pub(crate) struct LocalPreviewRoomCleanupGuard {
    paths: Vec<crate::tunnel_cli::TunnelStatePaths>,
    initial_room_id: String,
    active_room_id: Arc<Mutex<String>>,
}

impl LocalPreviewRoomCleanupGuard {
    pub(crate) fn new(
        paths: Vec<crate::tunnel_cli::TunnelStatePaths>,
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
}

impl LocalPreviewRoomCleanupGuard {
    /// Keep the room's state after all: nothing is forgotten on drop.
    pub(crate) fn keep(&mut self) {
        self.initial_room_id.clear();
        if let Ok(mut id) = self.active_room_id.lock() {
            id.clear();
        }
    }
}

impl Drop for LocalPreviewRoomCleanupGuard {
    fn drop(&mut self) {
        let current = self
            .active_room_id
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default();
        for p in &self.paths {
            if !current.is_empty() {
                crate::tunnel_cli::forget_stopped_local_room(p, &current);
            }
            if !self.initial_room_id.is_empty() && self.initial_room_id != current {
                crate::tunnel_cli::forget_stopped_local_room(p, &self.initial_room_id);
            }
        }
    }
}

fn persist_preview_host_room_key(
    stage_root: &Path,
    room: &crate::tunnel_cli::NewTunnelRoom<'_>,
    mark_active: bool,
) -> Result<PathBuf> {
    let rooms_dir = stage_root.join("tunnel-rooms");
    create_private_dir_0700(&rooms_dir)?;
    let stage_paths = crate::tunnel_cli::TunnelStatePaths {
        active_file: rooms_dir.join("active.json"),
        rooms_dir: rooms_dir.clone(),
    };
    let saved_path = if mark_active {
        crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(&stage_paths, room)?
    } else {
        crate::tunnel_cli::save_host_created_tunnel_room_at(&rooms_dir, room)?;
        let safe_id: String = room
            .room_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        rooms_dir.join(format!("{safe_id}.json"))
    };
    restrict_private_file_0600(&saved_path)?;
    if !cfg!(test) && !xcloom_core::config::is_cargo_test_process() {
        let home_paths = crate::tunnel_cli::TunnelStatePaths::home();
        if mark_active {
            crate::tunnel_cli::save_host_created_tunnel_room_as_active_at(&home_paths, room)
                .context("persisting preview tunnel room host key")?;
        } else {
            crate::tunnel_cli::save_host_created_tunnel_room(room)
                .context("persisting preview tunnel room host key")?;
        }
    }
    Ok(saved_path)
}

pub async fn execute_preview(opts: &PreviewOptions, background_for_mcp: bool) -> Result<Value> {
    Box::pin(execute_preview_internal(opts, background_for_mcp, None)).await
}

pub(super) fn apply_live_summary_to_report(
    report: &mut Value,
    summary: &crate::preview_live::LivePreviewLoopSummary,
    once: bool,
) -> Result<()> {
    let last_outcome = summary
        .outcomes
        .iter()
        .rev()
        .find_map(|e| xcloom_pack::live_preview::terminal_outcome(&e.kind));
    let once_failed = once
        && last_outcome
            .is_some_and(|(_, o)| o != xcloom_pack::live_preview::HotWaitOutcome::Applied);
    let live_ok = summary.stats.failed == 0 && !summary.stats.degraded && !once_failed;
    if let Some(obj) = report.as_object_mut() {
        obj.insert("ok".to_string(), json!(live_ok));
        obj.insert("live".to_string(), json!(true));
        obj.insert("live_interrupted".to_string(), json!(summary.interrupted));
        if summary.stats.degraded {
            obj.insert("status".to_string(), json!("degraded"));
        } else if once_failed {
            obj.insert("status".to_string(), json!("failed"));
        }
        obj.insert(
            "live_stats".to_string(),
            serde_json::to_value(&summary.stats)?,
        );
        obj.insert(
            "live_outcomes".to_string(),
            serde_json::to_value(&summary.outcomes)?,
        );
        if !summary.full_ota_upgrades.is_empty() {
            obj.insert(
                "full_ota_upgrades".to_string(),
                serde_json::to_value(&summary.full_ota_upgrades)?,
            );
        }
        if !summary.received_artifacts.is_empty() {
            obj.insert(
                "received_artifacts".to_string(),
                serde_json::to_value(&summary.received_artifacts)?,
            );
        }
    }
    Ok(())
}

/// The error text of the last settled attempt in `rep["live_outcomes"]`, if it failed.
fn last_failure_detail(rep: &Value) -> Option<String> {
    let last = rep["live_outcomes"]
        .as_array()?
        .iter()
        .rev()
        .find(|e| e["gen"].is_u64() || e["event"] == json!("needs_full_ota"))?;
    match last["event"].as_str()? {
        "applied" => None,
        "compile_failed" | "apply_failed" => last["error"].as_str().map(str::to_string),
        "needs_full_ota" => Some(format!(
            "needs a full .dev reinstall: {}",
            last["reasons"]
                .as_array()
                .map(|r| r
                    .iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", "))
                .unwrap_or_default()
        )),
        other => Some(format!("ended with {other}")),
    }
}

pub(super) fn check_live_preview_exit_status(rep: &Value, once: bool) -> Result<()> {
    if rep["live"] != json!(true) {
        return Ok(());
    }
    let degraded = rep["live_stats"]["degraded"].as_bool().unwrap_or(false);
    let detail = last_failure_detail(rep);
    if degraded {
        let consec = rep["live_stats"]["consecutive_failures"]
            .as_u64()
            .unwrap_or(0);
        return Err(CliError::err(
            "live_preview_degraded",
            format!(
                "xcloom preview --live degraded after {consec} consecutive failure(s): {}",
                detail
                    .as_deref()
                    .unwrap_or("consecutive hot-reload failures exceeded --max-failures")
            ),
        ));
    }
    if once && (detail.is_some() || rep["ok"] == json!(false)) {
        return Err(CliError::err(
            "live_preview_failed",
            format!(
                "xcloom preview --live --once failed: {}",
                detail.as_deref().unwrap_or("hot-reload batch failed")
            ),
        ));
    }
    Ok(())
}

pub(super) fn resolve_effective_no_runtime(opts: &PreviewOptions) -> bool {
    opts.no_runtime || (opts.persist && !opts.live)
}

/// URL schemes the `.dev` app registers: `xcloom`, so a pairing link opened in Safari or the
/// Camera reaches the injected runtime (it handles `xcloom://pair` and `xcloom://edge-pair`
/// from `scene(_:openURLContexts:)` and cold-start URL contexts, with an approval sheet).
pub(crate) fn preview_url_schemes(no_runtime: bool) -> Vec<String> {
    if no_runtime {
        Vec::new()
    } else {
        vec!["xcloom".to_string()]
    }
}

/// `Info.plist` keys written into the `.dev` app. All of them are public: the room token and pair
/// secret must never travel inside an IPA that the relay stores and anyone with the install link
/// can download. Written: the host public key (the app pins it); in relay mode the relay base URL
/// (`XCLoomRelayUrl`), and with `--live` the pairing claim id (`XCLoomPairClaimId`) the app
/// exchanges a 6-digit code against. The tunnel URL and room ID (`XCLoomTunnelUrl`,
/// `XCLoomRoomId`) stay out, because the runtime treats a partial set of those keys as an
/// incomplete configuration and would then ignore a pairing it saved from the pairing link.
pub(crate) fn preview_pairing_plist(
    host_pubkey_b64: Option<&str>,
    no_runtime: bool,
    relay_url: Option<&str>,
    pair_claim_id: Option<&str>,
) -> BTreeMap<String, String> {
    let mut keys = BTreeMap::new();
    if no_runtime {
        return keys;
    }
    if let Some(pub_b64) = host_pubkey_b64 {
        keys.insert("XCLoomHostPubkey".to_string(), pub_b64.to_string());
    }
    if let Some(url) = relay_url {
        keys.insert(
            xcloom_pack::ota::PLIST_KEY_RELAY_URL.to_string(),
            url.to_string(),
        );
        if let Some(claim_id) = pair_claim_id {
            keys.insert(
                xcloom_pack::ota::PLIST_KEY_PAIR_CLAIM_ID.to_string(),
                claim_id.to_string(),
            );
        }
    }
    keys
}

/// What a transport branch yields: public base URL, room id, room token, host public key, pair
/// secret, saved host room key path and the live tunnel client.
type PublicEndpoint = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<PathBuf>,
    Option<EdgeTunnelHostClient>,
);

/// Code of `--relay-url` naming a relay that does not take `xcloom login` credentials, with no
/// `--relay-token`.
pub(crate) const RELAY_TOKEN_REQUIRED: &str = "XCLOOM-PREVIEW-RELAY-TOKEN-REQUIRED";

/// Publishing to `relay_base` found no upload credentials. The XCLoom relay takes the
/// `xcloom login` credentials, so that case is the shared login-required error; any other relay
/// never receives them and needs its own `--relay-token`.
pub(super) fn relay_credentials_missing_error(relay_base: &str) -> anyhow::Error {
    relay_credentials_missing_error_for(
        relay_base,
        super::relay_auth::relay_takes_login_credentials(relay_base),
    )
}

pub(super) fn relay_credentials_missing_error_for(
    relay_base: &str,
    takes_login_credentials: bool,
) -> anyhow::Error {
    // `relay_base` is the user's `--relay-url` and may carry `user:password@`.
    let relay_base = crate::sensitive_args::redact_url_arg(relay_base);
    if takes_login_credentials {
        return xcloom_core::config::LoginRequired::new(format!(
            "publishing a preview to {relay_base} needs XCLoom Cloud credentials"
        ))
        .into();
    }
    CliError::with_facts(
        "usage_error",
        format!(
            "{RELAY_TOKEN_REQUIRED}: {relay_base} is not an XCLoom relay, so `xcloom login` credentials are never sent to it; pass the upload token that relay issued with `--relay-token <TOKEN>`, or use `--tunnel cloudflare`"
        ),
        crate::error_guidance::ErrorFacts {
            next_command: Some(format!(
                "xcloom preview --relay-url {} --relay-token <TOKEN>",
                crate::error_guidance::quote(&relay_base)
            )),
            ..Default::default()
        },
    )
}

/// The folder the live loop watches. A preview that built its app already said which folder it
/// uses, so the loop gets that folder and stays quiet; with `--target` the loop says it.
fn live_watch_dir(opts: &PreviewOptions) -> PathBuf {
    if opts.target.is_some() {
        opts.repo.clone()
    } else {
        super::source_app::preview_project_dir(&opts.repo)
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
fn spawn_mcp_live_session(
    mut params: crate::preview_live::LivePreviewSessionParams,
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
        params.session_lock =
            Some(xcloom_pack::live_preview::session_ipc::SessionLock::acquire(&session_paths)?);
    }
    let live_log = session_paths.events.clone();
    let live_session_dir = session_paths.dir.clone();
    params.artifacts_dir = Some(artifacts_dir.clone());
    params.output = crate::preview_live::LiveOutput::Quiet;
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

/// The options and notice for the local-tunnel retry when `err` is an [`AutoRelayFallback`].
/// Pure.
///
/// [`AutoRelayFallback`]: super::tunnel_plan::AutoRelayFallback
pub(super) fn local_tunnel_retry(
    err: &anyhow::Error,
    opts: &PreviewOptions,
) -> Option<(PreviewOptions, String)> {
    let fallback = err.downcast_ref::<super::tunnel_plan::AutoRelayFallback>()?;
    Some((
        PreviewOptions {
            tunnel: "cloudflare".to_string(),
            ..opts.clone()
        },
        fallback.to_string(),
    ))
}

/// One preview. An `auto` run the XCLoom relay refuses ([`AutoRelayFallback`]) starts again,
/// once, on the local cloudflared tunnel, and its report carries the notice.
///
/// [`AutoRelayFallback`]: super::tunnel_plan::AutoRelayFallback
pub(super) async fn execute_preview_internal(
    opts: &PreviewOptions,
    background_for_mcp: bool,
    relay_api_base_override: Option<&str>,
) -> Result<Value> {
    let first = Box::pin(execute_preview_internal_impl(
        opts,
        background_for_mcp,
        relay_api_base_override,
        None,
    ))
    .await;
    let Some((local, notice)) = first
        .as_ref()
        .err()
        .and_then(|e| local_tunnel_retry(e, opts))
    else {
        return first;
    };
    if !opts.json {
        eprintln!("xcloom preview: {notice}");
    }
    Box::pin(execute_preview_internal_impl(
        &local,
        background_for_mcp,
        relay_api_base_override,
        Some(notice),
    ))
    .await
}

async fn execute_preview_internal_impl(
    opts: &PreviewOptions,
    background_for_mcp: bool,
    relay_api_base_override: Option<&str>,
    fallback_notice: Option<String>,
) -> Result<Value> {
    if opts.live && opts.prepare_only.is_some() {
        return Err(CliError::err(
            "invalid_arguments",
            "`--live` cannot be combined with `--prepare-only` (`--prepare-only` stages files without serving a live E2EE preview tunnel)",
        ));
    }
    if opts.live && opts.no_live {
        return Err(CliError::err(
            "invalid_arguments",
            "`--live` cannot be combined with `--no-live`",
        ));
    }
    if opts.live && opts.no_runtime {
        return Err(CliError::err(
            "invalid_arguments",
            "`--live` cannot be combined with `--no-runtime` (live hot-reload requires the injected `.dev` runtime dylib)",
        ));
    }
    if opts.persist {
        // Fast path: uploading an already-packaged `.ipa` directly to XCLoom Cloud `/v1/previews`
        // without requiring local signing credentials or an ephemeral cloudflared tunnel.
        let has_resign_inputs = opts.p12.is_some()
            || opts.cert.is_some()
            || opts.key.is_some()
            || opts.profile.is_some()
            || opts.device_udid.is_some()
            || opts.prepare_only.is_some()
            || opts.live;
        if let Some(ref target) = opts.target {
            let is_ipa = target.is_file()
                && target
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("ipa"));
            if is_ipa && !has_resign_inputs {
                let meta = crate::cloud_cli::extract_ipa_preview_metadata(target)?;
                let (_, branch, commit_sha) = crate::cloud_cli::detect_git_context(&opts.repo);
                let resolved_build_id =
                    crate::cloud_cli::resolve_upload_build_id(opts.build_id.as_deref());
                let uploaded = crate::cloud_cli::upload_cloud_preview(
                    crate::cloud_cli::CloudPreviewUploadRequest {
                        ipa_path: target,
                        app_name: &meta.app_name,
                        bundle_id: &meta.bundle_id,
                        version: &meta.version,
                        build_number: &meta.build_number,
                        branch: &branch,
                        commit_sha: &commit_sha,
                        icon_png: meta.icon_png.as_deref(),
                        passcode: opts.passcode.as_deref(),
                        build_id: resolved_build_id.as_deref(),
                    },
                )
                .await?;
                return Ok(json!({
                    "ok": true,
                    "status": "persisted",
                    "persisted": true,
                    "id": uploaded["id"],
                    "display_name": uploaded["app_name"],
                    "bundle_id": uploaded["bundle_id"],
                    "version": uploaded["version"],
                    "build_number": uploaded["build_number"],
                    "ipa_path": target,
                    "install_url": uploaded["url"],
                    "manifest_url": uploaded["manifest_url"],
                    "ipa_url": uploaded["ipa_url"],
                    "itms_services_url": uploaded["itms_url"],
                    "qr_svg": uploaded["qr_svg"],
                    "qr_utf8": uploaded["qr_utf8"],
                    "expires_at": uploaded["expires_at"],
                    "passcode_protected": uploaded["passcode_protected"],
                    "cloud_preview": uploaded,
                }));
            }
        }
    }
    let explicit_relay_url = opts
        .relay_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty());
    // `--prepare-only` writes the relay into the app and the QR codes, so it names one itself.
    if opts.prepare_only.is_some() && explicit_relay_url.is_none() {
        bail!(
            "XCLOOM-PREVIEW-PUBLIC-HTTPS-REQUIRED: `--prepare-only` requires `--relay-url https://<host>` so pairing plist keys and QR URLs never use 127.0.0.1"
        );
    }
    let signed_in = opts.relay_url.is_none() && super::relay_auth::hosted_relay_signed_in();
    let tunnel_plan = super::tunnel_plan::plan_preview_tunnel(
        &opts.tunnel,
        opts.relay_url.as_deref(),
        signed_in,
    )
    .map_err(|e| {
        anyhow!(
            "XCLOOM-PREVIEW-PUBLIC-HTTPS-REQUIRED: {e}; 127.0.0.1 and localhost URLs are never emitted for physical devices"
        )
    })?;
    let explicit_relay_base = match tunnel_plan.relay_base() {
        Some(raw) => Some(validate_public_https_relay_url(raw)?),
        None => None,
    };

    let is_prepare_only = opts.prepare_only.is_some();
    let is_persist_only = opts.persist && !opts.live && !is_prepare_only;
    let relay_planned = !is_prepare_only && !is_persist_only && explicit_relay_base.is_some();
    let relay_auth_token = if relay_planned {
        let relay_base = explicit_relay_base.as_deref().unwrap_or("");
        // `auto` chose the XCLoom relay because of `xcloom login`, so only that login goes there,
        // never an OTA token meant for the user's own relay.
        let token = if tunnel_plan.may_fall_back() {
            super::relay_auth::xcloom_login_token()
        } else {
            resolve_relay_upload_token(opts.relay_token.as_deref(), relay_base)
        };
        Some(token.ok_or_else(|| relay_credentials_missing_error(relay_base))?)
    } else {
        None
    };

    let temp_holder = tempfile::tempdir().context("creating preview staging directory")?;
    let stage_root = match opts.prepare_only {
        Some(ref out_dir) => {
            create_private_dir_0700(out_dir)
                .with_context(|| format!("creating --prepare-only dir {}", out_dir.display()))?;
            out_dir.clone()
        }
        None => {
            create_private_dir_0700(temp_holder.path())?;
            temp_holder.path().to_path_buf()
        }
    };

    let mut eager_session_lock = if opts.live && opts.prepare_only.is_none() {
        let watch_dir = live_watch_dir(opts);
        if let Ok(canon) = fs::canonicalize(&watch_dir) {
            let paths = crate::preview_live::live_session_paths_for_repo(
                &crate::project_detect::rebase_to_native_ios_subdir(canon),
            );
            paths.create()?;
            Some(xcloom_pack::live_preview::session_ipc::SessionLock::acquire(&paths)?)
        } else {
            None
        }
    } else {
        None
    };

    let resolved_src = Box::pin(resolve_source_app(opts, &stage_root)).await?;
    let src_app = resolved_src.app_path;
    let source_tags_stage = resolved_src.source_tags_stage;
    let resolved_adhoc_inspect = resolved_src.adhoc_inspect_used;
    let source_tag_warnings = resolved_src.warnings;
    let canonical_src_app = fs::canonicalize(&src_app)
        .with_context(|| format!("canonicalizing {}", src_app.display()))?;
    let info_path = if src_app.join("Info.plist").is_file() {
        src_app.join("Info.plist")
    } else {
        bail!("missing Info.plist inside {}", src_app.display());
    };
    let (orig_dict, _) = read_plist_preserving_format(&info_path)?;
    let orig_bid = orig_dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("{} missing CFBundleIdentifier", info_path.display()))?
        .to_string();
    let orig_ver = orig_dict
        .get("CFBundleShortVersionString")
        .or_else(|| orig_dict.get("CFBundleVersion"))
        .and_then(|v| v.as_string())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("1.0")
        .trim()
        .to_string();

    let suffix = opts.bundle_id_suffix.trim();
    let dev_bid = if suffix.is_empty() || orig_bid.ends_with(suffix) {
        orig_bid.clone()
    } else {
        format!("{orig_bid}{suffix}")
    };

    let mut effective_team_id = opts.team_id.trim().to_string();
    if effective_team_id.is_empty() {
        if let Some(ref prof_p) = opts.profile
            && let Ok(pm) = ProvisioningProfileMeta::from_file(prof_p)
        {
            effective_team_id = pm.team_id;
        }
        if effective_team_id.is_empty() {
            effective_team_id = crate::doctor_cli::detect_team_id_in_repo(&opts.repo);
        }
    }

    let mut effective_profile = opts.profile.clone();
    let mut warnings = source_tag_warnings;
    warnings.extend(fallback_notice);
    if opts.source_tags && opts.target.is_some() {
        warnings.push(
            "--source-tags only applies when building from --repo; prebuilt --target was used without SwiftUI source tagging"
                .to_string(),
        );
    }
    let mut host_tx_check: Option<crate::preview_live::symbols::HostBinaryTxCheck> = None;
    let mut host_tx_warning: Option<String> = None;
    if opts.live
        && let Ok(check) =
            crate::preview_live::symbols::inspect_app_bundle_swift_tx_slots(&canonical_src_app)
    {
        if !check.has_swift_tx_slots {
            let w = crate::preview_live::symbols::format_missing_tx_slots_warning(
                &check,
                opts.target.is_some(),
            );
            warnings.push(w.clone());
            host_tx_warning = Some(w);
        }
        host_tx_check = Some(check);
    }
    // Without `--device-udid`, a profile that covers a connected iPhone is preferred, for the
    // app and its nested bundles; the probe runs only when one of them would use it.
    let connected_udids = if super::signing_defaults::should_probe_connected_devices(
        opts.device_udid.is_some(),
        effective_profile.is_some(),
        !opts.extension_profile.is_empty(),
        super::signing_defaults::has_nested_bundles(&src_app),
    ) {
        super::signing_defaults::connected_device_udids()
    } else {
        Vec::new()
    };
    let prov_cache = resolve_preview_prov_cache_dir();
    let signing_backend = match resolve_explicit_signing(opts)? {
        Some(mat) => PreviewSigningBackend::Pure(mat),
        None => super::signing::resolve_preview_signing_preferring_devices(
            prov_cache.as_deref(),
            &dev_bid,
            &orig_bid,
            opts.device_udid.as_deref(),
            &connected_udids,
            &mut effective_team_id,
            &mut effective_profile,
            &mut warnings,
            opts.json,
        )?,
    };

    let prof_path = effective_profile.ok_or_else(|| {
        anyhow!(
            "XCLOOM-PREVIEW-PROFILE-REQUIRED: physical-device preview requires a Development or Ad Hoc .mobileprovision covering '{dev_bid}' (`--profile` or cached in ~/.cache/xcloom/provisioning)"
        )
    })?;
    let prof_meta = ProvisioningProfileMeta::from_file(&prof_path)?;
    // Nested `.appex` / Watch bundles: `--extension-profile`, or else every local profile of the
    // same team, channel and certificate that can cover a bundle under the `.dev` ID (the signer
    // picks one per bundle).
    let extension_profiles: Vec<PathBuf> = if !opts.extension_profile.is_empty() {
        super::signing::check_extension_profiles_cover_udid(
            &opts.extension_profile,
            opts.device_udid.as_deref(),
            &effective_team_id,
        )?;
        opts.extension_profile.clone()
    } else if super::signing_defaults::has_nested_bundles(&src_app) {
        let cert_sha256 = match &signing_backend {
            PreviewSigningBackend::Pure(mat) => xcloom_pack::ota::signing_leaf_certificate(mat)
                .map(|der| hex::encode(Sha256::digest(der))),
            PreviewSigningBackend::MacOsKeychain(plan) => plan.identity.cert_sha256_hex.clone(),
        };
        let found = super::signing_defaults::discover_extension_profiles(
            prov_cache.as_deref(),
            &super::signing_defaults::ExtensionPoolCriteria {
                root_profile: &prof_path,
                team_id: &effective_team_id,
                channel: prof_meta.profile_channel,
                cert_sha256: cert_sha256.as_deref(),
                dev_bundle_id: &dev_bid,
                required_udid: opts.device_udid.as_deref(),
                preferred_udids: &connected_udids,
                now_unix: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0),
            },
        );
        if !found.is_empty() {
            warnings.push(format!(
                "offered {} local provisioning profile(s) to the nested extensions (pass --extension-profile to choose)",
                found.len()
            ));
        }
        found
    } else {
        Vec::new()
    };
    if let Some(ref udid) = opts.device_udid
        && !prof_meta.contains_device_udid(udid)
    {
        return Err(format_udid_unprovisioned_error(
            udid,
            &prof_meta,
            &dev_bid,
            if effective_team_id.is_empty() {
                &prof_meta.team_id
            } else {
                &effective_team_id
            },
        ));
    }
    if effective_team_id.is_empty() {
        effective_team_id = prof_meta.team_id.clone();
    }
    if let Some(leaf_der) = signing_backend.leaf_cert_der()
        && !prof_meta.contains_cert_der(leaf_der)
    {
        let fp = hex::encode(Sha256::digest(leaf_der));
        bail!(
                "signing leaf certificate (sha256={fp}) is not listed in .mobileprovision '{}' DeveloperCertificates ({:?})",
                prof_meta.name,
                prof_meta.cert_sha256s
            );
    }

    let effective_no_runtime = resolve_effective_no_runtime(opts);
    let include_overlay = !effective_no_runtime && !opts.no_overlay;
    let runtime_dylibs = if effective_no_runtime {
        Vec::new()
    } else {
        ensure_cached_ios_hot_runtime_dylibs(opts.runtime_dylib.as_deref(), include_overlay)?
    };

    let upgrade_token = generate_capability_token_hex();
    let once_notify = Arc::new(Notify::new());
    let shared_slot = Arc::new(Mutex::new(PreviewClaimSlot {
        claim_token: String::new(),
        claimed: true,
        claimed_at: None,
        ipa_retired: true,
        ipa_size: 0,
        downloaded_ranges: Vec::new(),
        expires_at: Instant::now(),
        artifact: OtaArtifact {
            token: String::new(),
            ipa_path: PathBuf::new(),
            bundle_id: String::new(),
            version: String::new(),
            title: String::new(),
            ..Default::default()
        },
        public_base_url: String::new(),
    }));
    let shared_resign_ctx: Arc<std::sync::OnceLock<PreviewResignContext>> =
        Arc::new(std::sync::OnceLock::new());
    let room_state_paths = preview_room_state_paths(&stage_root);

    let mut live_srv_stop_tx: Option<tokio::sync::oneshot::Sender<()>> = None;
    let mut live_srv_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut live_local_port: u16 = 0;
    let mut cf_guard: Option<CloudflaredTunnelHandle> = None;
    let mut local_room_guard: Option<LocalPreviewRoomCleanupGuard> = None;
    let mut local_room_active_id: Option<Arc<Mutex<String>>> = None;

    // The relay is tried before the tuple below: an `auto` run that the XCLoom relay refuses
    // moves to the local tunnel instead of stopping.
    // A room this run creates on the relay is forgotten from local state unless its upload
    // succeeds; the relay drops an unpaired room when it expires.
    let mut fresh_relay_room: Option<String> = None;
    let relay_endpoint: Option<PublicEndpoint> = if relay_planned {
        let attempt: Result<PublicEndpoint> = async {
            let base = explicit_relay_base.clone().unwrap();
            Ok(if opts.no_runtime {
                // Static CI OTA mode: no runtime dylib, no E2EE pairing keys, and no `/v1/edge/rooms`
                // allocation; upload ONLY `app.ipa` + `manifest.plist` and exit cleanly.
                (base, None, None, None, None, None, None)
            } else {
                let api_base = relay_api_base_override.unwrap_or(base.as_str()).to_string();
                let auth_tok = relay_auth_token.clone().unwrap();
                let resolved_host = crate::tunnel_cli::resolve_host_keypair(
                    &room_state_paths,
                    opts.ephemeral_host_key,
                )?;
                let pub_b64 = resolved_host.keypair.public_key_x963_b64();
                // When reusing a fixed `--relay-url` with a persistent host key, try R-5 `rotate_room`
                // continuity first so an already-paired iPhone transitions seamlessly without re-pairing.
                let continued = if opts.live && resolved_host.is_persistent {
                    crate::tunnel_cli::rotation::try_continue_relay_room_via_rotation(
                        &room_state_paths,
                        &base,
                        &api_base,
                        Some(&auth_tok),
                        resolved_host.scalar_bytes(),
                        &pub_b64,
                    )
                    .await
                } else {
                    None
                };
                if let Some(cont) = continued {
                    if !opts.json {
                        eprintln!(
                            "xcloom preview --live: continued paired device {} from room {} -> {} via R-5 rotate_room",
                            cont.device_fingerprint, cont.old_room_id, cont.room_id
                        );
                    }
                    let saved_key_path = room_state_paths
                        .rooms_dir
                        .join(format!("{}.json", cont.room_id));
                    (
                        base,
                        Some(cont.room_id),
                        Some(cont.room_token),
                        Some(cont.host_pubkey_x963_b64),
                        Some(cont.pair_secret),
                        Some(saved_key_path),
                        Some(cont.client),
                    )
                } else {
                    let mut creator = EdgeTunnelHostClient::new()?
                        .with_create_room_token(Some(auth_tok))
                        .with_auto_rotate(false)
                        .with_persistent_host_scalar(resolved_host.persistent_scalar())
                        .with_device_relay_url(Some(base.clone()));
                    let (rid, rtok, _, pair_payload) = creator
                        .create_room_with_keypair(&api_base, None, resolved_host.keypair.clone())
                        .await
                        .with_context(|| {
                            format!(
                                "XCLOOM-PREVIEW-RELAY-UNAVAILABLE: failed to create E2EE preview room on relay '{base}'"
                            )
                        })?;
                    fresh_relay_room = Some(rid.clone());
                    let secret = pair_payload.pair_secret.ok_or_else(|| {
                        anyhow!(
                            "XCLOOM-PREVIEW-RELAY-UNAVAILABLE: relay room creation returned no pair_secret"
                        )
                    })?;
                    let saved_key_path = persist_preview_host_room_key(
                        &stage_root,
                        &crate::tunnel_cli::NewTunnelRoom {
                            relay_url: &base,
                            host_relay_url: Some(&api_base),
                            room_id: &rid,
                            room_token: &rtok,
                            host_scalar: resolved_host.scalar_bytes(),
                            pair_secret: &secret,
                            local_hub: false,
                            create_room_token: None,
                        },
                        opts.live,
                    )?;
                    (
                        base,
                        Some(rid),
                        Some(rtok),
                        Some(pub_b64),
                        Some(secret),
                        Some(saved_key_path),
                        Some(creator),
                    )
                }
            })
        }
        .await;
        Some(attempt.map_err(|e| super::tunnel_plan::mark_auto_fallback(&tunnel_plan, e))?)
    } else {
        None
    };
    let mut fresh_relay_room_guard = fresh_relay_room.map(|id| {
        LocalPreviewRoomCleanupGuard::new(preview_local_room_cleanup_paths(&stage_root), id).0
    });
    let is_external_relay_publish = relay_endpoint.is_some();
    if relay_endpoint.is_none()
        && !is_prepare_only
        && !is_persist_only
        && let super::tunnel_plan::TunnelPlan::Cloudflare {
            notice: Some(notice),
        } = &tunnel_plan
    {
        if !opts.json {
            eprintln!("xcloom preview: {notice}");
        }
        warnings.push((*notice).to_string());
    }

    let (
        public_base_url,
        room_id,
        room_token,
        host_pubkey_b64,
        pair_secret,
        host_room_key_path,
        live_tunnel_client,
    ) = if is_prepare_only || is_persist_only {
        let base = if is_persist_only {
            let (cloud_url, _) = crate::cloud_cli::require_cloud_credentials(None, None)?;
            cloud_url
        } else {
            explicit_relay_base
                .clone()
                .ok_or_else(|| anyhow!("--prepare-only requires --relay-url https://..."))?
        };
        if effective_no_runtime {
            (base, None, None, None, None, None, None)
        } else {
            let resolved_host = crate::tunnel_cli::resolve_host_keypair(
                &room_state_paths,
                opts.ephemeral_host_key,
            )?;
            let pub_b64 = resolved_host.keypair.public_key_x963_b64();
            let secret = generate_pair_secret_hex();
            let rid = format!("prv-{}", &generate_capability_token_hex()[..16]);
            let rtok = generate_capability_token_hex();
            let saved_key_path = persist_preview_host_room_key(
                &stage_root,
                &crate::tunnel_cli::NewTunnelRoom {
                    relay_url: &base,
                    host_relay_url: None,
                    room_id: &rid,
                    room_token: &rtok,
                    host_scalar: resolved_host.scalar_bytes(),
                    pair_secret: &secret,
                    local_hub: false,
                    create_room_token: None,
                },
                false,
            )?;
            (
                base,
                Some(rid),
                Some(rtok),
                Some(pub_b64),
                Some(secret),
                Some(saved_key_path),
                None,
            )
        }
    } else if let Some(endpoint) = relay_endpoint {
        endpoint
    } else {
        let hub_state = PreviewHubState {
            slot: shared_slot.clone(),
            upgrade_token: upgrade_token.clone(),
            resign_ctx: shared_resign_ctx.clone(),
            once_notify: once_notify.clone(),
        };
        let (router, local_create_token) = build_preview_router_with_token(hub_state);
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", opts.port))
            .await
            .with_context(|| format!("binding local preview hub on 127.0.0.1:{}", opts.port))?;
        live_local_port = listener.local_addr()?.port();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        live_srv_stop_tx = Some(stop_tx);
        let bg_once_notify = once_notify.clone();
        let once_flag = opts.once;
        // A live session started by MCP runs until `xcloom_ota stop`, not for the idle TTL.
        let idle_ttl_applies = !opts.live;
        live_srv_task = Some(tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    if background_for_mcp {
                        tokio::select! {
                            _ = stop_rx => {}
                            _ = bg_once_notify.notified(), if once_flag => {}
                            _ = tokio::time::sleep(MCP_SERVICE_IDLE_TTL), if idle_ttl_applies => {}
                        }
                    } else {
                        let _ = stop_rx.await;
                    }
                })
                .await;
        }));

        let lport = live_local_port;
        let handle = tokio::task::spawn_blocking(move || {
            CloudflaredTunnelHandle::spawn(lport, Duration::from_secs(20))
        })
        .await
        .context("joining cloudflared startup task")??;
        let base_url = validate_public_https_relay_url(&handle.public_url)?;
        cf_guard = Some(handle);
        if opts.no_runtime {
            (base_url, None, None, None, None, None, None)
        } else {
            let room_api_base = format!("http://127.0.0.1:{live_local_port}");
            let resolved_host = crate::tunnel_cli::resolve_host_keypair(
                &room_state_paths,
                opts.ephemeral_host_key,
            )?;
            let pub_b64 = resolved_host.keypair.public_key_x963_b64();
            let mut creator = EdgeTunnelHostClient::new()?
                .with_create_room_token(Some(local_create_token.clone()))
                .with_auto_rotate(false)
                .with_persistent_host_scalar(resolved_host.persistent_scalar())
                .with_device_relay_url(Some(base_url.clone()));
            let (rid, rtok, _, pair_payload) = creator
                .create_room_with_keypair(&room_api_base, None, resolved_host.keypair.clone())
                .await
                .context("creating E2EE preview room on local preview hub")?;
            let secret = pair_payload.pair_secret.ok_or_else(|| {
                anyhow!("local preview hub room creation returned no pair_secret")
            })?;
            let saved_key_path = persist_preview_host_room_key(
                &stage_root,
                &crate::tunnel_cli::NewTunnelRoom {
                    relay_url: &base_url,
                    host_relay_url: Some(&room_api_base),
                    room_id: &rid,
                    room_token: &rtok,
                    host_scalar: resolved_host.scalar_bytes(),
                    pair_secret: &secret,
                    local_hub: true,
                    create_room_token: Some(&local_create_token),
                },
                opts.live,
            )?;
            let (guard, active_tracker) = LocalPreviewRoomCleanupGuard::new(
                preview_local_room_cleanup_paths(&stage_root),
                rid.clone(),
            );
            local_room_guard = Some(guard);
            local_room_active_id = Some(active_tracker);
            (
                base_url,
                Some(rid),
                Some(rtok),
                Some(pub_b64),
                Some(secret),
                Some(saved_key_path),
                Some(creator),
            )
        }
    };

    // The `.dev` IPA is uploaded to the relay and downloadable by anyone with the install link,
    // so it carries no pairing secrets. The room token and pair secret reach the device out of
    // band through the pairing link printed on this host's terminal (and saved to 0600 files).
    let pairing = match (&room_id, &room_token, &host_pubkey_b64, &pair_secret) {
        (Some(rid), Some(rtok), Some(pub_b64), Some(secret)) if !effective_no_runtime => {
            let pair = xcloom_sim::EdgeTunnelPairPayload::new(
                &public_base_url,
                rid,
                rtok,
                pub_b64,
                secret,
            );
            let safe_id: String = rid
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            let handout = crate::tunnel_cli::pairing::write_pairing_handout(
                &stage_root.join("tunnel-rooms"),
                &safe_id,
                &pair,
            )?;
            Some((pair, handout))
        }
        _ => None,
    };
    // Relay mode with `--live` and overlay enabled: the app pairs by exchanging a 6-digit code in
    // the overlay's Pair with Mac sheet. Under `--no-overlay`, omit `XCLoomPairClaimId` and pair
    // directly via the pinned `xcloom://edge-pair` URL.
    let pair_claim_id =
        (is_external_relay_publish && opts.live && include_overlay && pairing.is_some())
            .then(relay_pair::generate_pair_claim_id);
    let mut tunnel_pairing_plist = preview_pairing_plist(
        host_pubkey_b64.as_deref(),
        effective_no_runtime,
        is_external_relay_publish.then_some(public_base_url.as_str()),
        pair_claim_id.as_deref(),
    );
    if !effective_no_runtime {
        tunnel_pairing_plist.insert(
            "XCLoomBundleBuildId".to_string(),
            crate::ota_cli::random_hex(16),
        );
    }
    let pairing_note = if include_overlay {
        "Open the pairing link on the device after installing. The app shows an approval sheet with the host key fingerprint; it must equal host_fingerprint. Nothing secret is stored in the IPA."
    } else {
        "Zero-overlay mode (--no-overlay): open the pairing link (xcloom://edge-pair) on the device after installing; the kernel auto-connects only when host_pub matches the signed Info.plist XCLoomHostPubkey. Nothing secret is stored in the IPA."
    };
    let pairing_report = pairing.as_ref().map(|(_, h)| {
        json!({
            "pair_link_file": h.pair_link_file,
            "pair_qr_svg_file": h.pair_qr_svg_file,
            "pair_qr_png_file": h.pair_qr_png_file,
            "device_env_file": h.device_env_file,
            "host_fingerprint": host_pubkey_b64
                .as_deref()
                .and_then(|k| xcloom_core::edge_tunnel::tunnel_key_fingerprint(k).ok()),
            "note": pairing_note,
        })
    });

    let entitlements_policy: EntitlementsPolicy = opts.entitlements.parse()?;
    let app_folder_name = src_app
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("App.app");
    let payload_dir = stage_root.join("Payload");
    let dst_app = payload_dir.join(app_folder_name);
    if dst_app.exists() {
        fs::remove_dir_all(&dst_app)?;
    }
    create_private_dir_0700(&payload_dir)?;

    let sbs_opts = SideBySideOptions {
        bundle_id_suffix: opts.bundle_id_suffix.clone(),
        team_id: effective_team_id.clone(),
        profile_path: Some(prof_path.clone()),
        extra_profile_paths: extension_profiles.clone(),
        entitlements_policy,
        inject_runtime_dylibs: runtime_dylibs.clone(),
        tunnel_pairing_plist: tunnel_pairing_plist.clone(),
        register_url_schemes: preview_url_schemes(effective_no_runtime),
        inject_mic_usage_description: include_overlay.then(|| DEFAULT_MIC_USAGE_DESC.to_string()),
        inject_camera_usage_description: include_overlay
            .then(|| DEFAULT_CAMERA_USAGE_DESC.to_string()),
        ..SideBySideOptions::default()
    };
    let sbs_rep = prepare_and_sign_preview_app(
        &src_app,
        &dst_app,
        &sbs_opts,
        &signing_backend,
        &effective_team_id,
        opts.device_udid.as_deref(),
    )?;
    warnings.extend(sbs_rep.warnings.clone());
    if !opts.json && !sbs_rep.entitlement_changes.is_empty() {
        eprintln!(
            "xcloom preview: changed entitlements to match the provisioning profiles:\n  {}",
            sbs_rep.entitlement_changes.join("\n  ")
        );
    }

    let installability = check_device_installability(&dst_app, signing_backend.leaf_cert_der())?;
    if !installability.installable {
        bail!(
            "prepared .dev bundle failed device-installability check:\n  {}",
            installability.problem_lines().join("\n  ")
        );
    }

    let ipa_path = stage_root.join("app-dev.ipa");
    pack_directory_to_ipa_zip(&stage_root, &["Payload"], &ipa_path)?;
    restrict_private_file_0600(&ipa_path)?;
    let ipa_size = fs::metadata(&ipa_path)?.len();

    if is_persist_only {
        let build_num = orig_dict
            .get("CFBundleVersion")
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("1");
        let (_, branch, commit_sha) = crate::cloud_cli::detect_git_context(&opts.repo);
        let resolved_build_id = crate::cloud_cli::resolve_upload_build_id(opts.build_id.as_deref());
        let uploaded =
            crate::cloud_cli::upload_cloud_preview(crate::cloud_cli::CloudPreviewUploadRequest {
                ipa_path: &ipa_path,
                app_name: &sbs_rep.display_name,
                bundle_id: &sbs_rep.bundle_id,
                version: &orig_ver,
                build_number: build_num,
                branch: &branch,
                commit_sha: &commit_sha,
                icon_png: None,
                passcode: opts.passcode.as_deref(),
                build_id: resolved_build_id.as_deref(),
            })
            .await?;
        return Ok(json!({
            "ok": true,
            "status": "persisted",
            "persisted": true,
            "id": uploaded["id"],
            "original_bundle_id": sbs_rep.original_bundle_id,
            "bundle_id": uploaded["bundle_id"],
            "display_name": uploaded["app_name"],
            "version": uploaded["version"],
            "build_number": uploaded["build_number"],
            "team_id": effective_team_id,
            "injected_runtime_dylib": sbs_rep.injected_runtime_dylib,
            "injected_runtime_dylibs": sbs_rep.injected_runtime_dylib_names,
            "no_overlay": opts.no_overlay,
            "install_url": uploaded["url"],
            "manifest_url": uploaded["manifest_url"],
            "ipa_url": uploaded["ipa_url"],
            "itms_services_url": uploaded["itms_url"],
            "qr_svg": uploaded["qr_svg"],
            "qr_utf8": uploaded["qr_utf8"],
            "expires_at": uploaded["expires_at"],
            "passcode_protected": uploaded["passcode_protected"],
            "installability": installability,
            "entitlement_changes": sbs_rep.entitlement_changes,
            "warnings": warnings,
            "cloud_preview": uploaded,
        }));
    }

    if is_external_relay_publish {
        let cap_token = format!("prv_{}", random_hex(24));
        let (install_url, manifest_url, ipa_url, itms_services_url) =
            build_relay_ota_urls(&public_base_url, &cap_token)?;
        let manifest_bytes = generate_ota_manifest_plist(
            &ipa_url,
            &sbs_rep.bundle_id,
            &orig_ver,
            &sbs_rep.display_name,
        )?;
        let api_base = relay_api_base_override.unwrap_or(public_base_url.as_str());
        let relay_token = relay_auth_token.as_deref().unwrap_or("");
        // The code is registered before the install link exists, so an app installed from it can
        // pair at once. It is needed only while this terminal runs the live loop. A failed
        // registration stops the run before anything is uploaded. With this Mac's persistent key
        // (the one baked into the app) the code also goes into the key's host slot, so apps
        // installed by earlier runs can use it.
        let pair_code = match (&pair_claim_id, &pairing) {
            (Some(claim_id), Some((pair, _))) => {
                let host_key = host_pubkey_b64
                    .as_deref()
                    .and_then(|pub_b64| {
                        crate::tunnel_cli::persistent_scalar_for_host_pubkey(
                            &room_state_paths,
                            pub_b64,
                        )
                    })
                    .and_then(|mut scalar| {
                        let key =
                            xcloom_core::edge_tunnel::TunnelKeyPair::from_secret_scalar_bytes(
                                &scalar,
                            )
                            .ok();
                        xcloom_core::edge_tunnel::zeroize_bytes(&mut scalar);
                        key
                    });
                Some(
                    relay_pair::register_relay_pair_code(
                        api_base,
                        relay_token,
                        claim_id,
                        &pair.pair_url,
                        host_key.as_ref(),
                    )
                    .await?,
                )
            }
            _ => None,
        };
        let host_pair_slot = match pair_code.as_ref().map(|c| &c.host_pair_slot) {
            Some(relay_pair::HostPairSlotRegistration::Registered(slot)) => Some(slot.clone()),
            Some(relay_pair::HostPairSlotRegistration::Failed(msg)) => {
                warnings.push(format!(
                    "pair code host slot not registered, so apps installed by earlier runs cannot use this code: {msg}"
                ));
                None
            }
            _ => None,
        };
        publish_preview_bundle_to_relay(
            api_base,
            &cap_token,
            relay_token,
            &ipa_path,
            &manifest_bytes,
            PREVIEW_CLAIM_TTL.as_secs(),
            pair_code.as_ref().and(pair_claim_id.as_deref()),
        )
        .await
        .map_err(|e| super::tunnel_plan::mark_auto_fallback(&tunnel_plan, e))?;
        if let Some(guard) = fresh_relay_room_guard.as_mut() {
            guard.keep();
        }

        write_private_file_0600(&stage_root.join("manifest.plist"), &manifest_bytes)?;
        // Persist external-relay QR artifacts outside the ephemeral `temp_holder` so `qr_png_path`
        // and `qr_svg_path` remain readable after one-shot `xcloom preview --relay-url` exits.
        let qr_dir = xcloom_core::cache_root::cache_root()
            .join("preview-qr")
            .join(&cap_token);
        create_private_dir_0700(&qr_dir)?;
        let qr = hub::write_preview_qr_artifacts(&qr_dir, &install_url)?;

        let mut report = json!({
            "ok": true,
            "status": "uploaded",
            "relay_uploaded": true,
            "no_runtime": effective_no_runtime,
            "no_live": opts.no_live,
            "original_bundle_id": sbs_rep.original_bundle_id,
            "bundle_id": sbs_rep.bundle_id,
            "display_name": sbs_rep.display_name,
            "version": orig_ver,
            "team_id": effective_team_id,
            "injected_runtime_dylib": sbs_rep.injected_runtime_dylib,
            "injected_runtime_dylibs": sbs_rep.injected_runtime_dylib_names,
            "no_overlay": opts.no_overlay,
            "dev_app_path": dst_app,
            "ipa_path": ipa_path,
            "host_room_key_path": host_room_key_path,
            "public_https_url": public_base_url,
            "install_url": install_url,
            "manifest_url": manifest_url,
            "ipa_url": ipa_url,
            "itms_services_url": itms_services_url,
            "single_claim": false,
            "ttl_secs": PREVIEW_CLAIM_TTL.as_secs(),
            "room_id": room_id,
            "pairing": pairing_report,
            "pair_claim_id": pair_claim_id,
            "host_pair_slot": host_pair_slot,
            "qr_version": qr.version,
            "qr_utf8": qr.utf8,
            "qr_svg": qr.svg,
            "qr_svg_path": qr.svg_path,
            "qr_png_path": qr.png_path,
            "installability": installability,
            "entitlement_changes": sbs_rep.entitlement_changes,
            "host_tx_slots": host_tx_check,
            "source_tags": source_tags_stage,
            "warnings": warnings,
        });
        write_private_file_0600(
            &stage_root.join("preview-report.json"),
            &serde_json::to_vec_pretty(&report)?,
        )?;
        if opts.live
            && !opts.no_live
            && let Some(tunnel_client) = live_tunnel_client
        {
            let mut code_display = pair_code
                .as_ref()
                .map(relay_pair::RegisteredPairCode::display);
            if background_for_mcp {
                // The agent that started the session shows the user the code.
                if let (Some(code), Some(display)) = (&pair_code, &code_display) {
                    report["pair_code"] = json!(display);
                    report["pair_code_expires_at_ms"] = json!(code.expires_at_ms);
                }
            } else if opts.json {
                let mut ready = hub::build_live_ready_json_event(&report, code_display.as_deref());
                if let (Some(code), Some(obj)) = (&pair_code, ready.as_object_mut()) {
                    obj.insert(
                        "pair_code_expires_at_ms".to_string(),
                        json!(code.expires_at_ms),
                    );
                }
                crate::emit_json_line(serde_json::to_string(&ready)?);
                let _ = std::io::stdout().flush();
            } else {
                println!(
                    "XCLoom Preview uploaded: {} ({})",
                    report["display_name"].as_str().unwrap_or(""),
                    report["bundle_id"].as_str().unwrap_or("")
                );
                println!("  Install Page   : {install_url}");
                println!("  Install QR PNG : {}", qr.png_path.display());
                println!("  OTA Link       : {itms_services_url}");
                println!("\n{}", qr.utf8);
                if let Some((pair, handout)) = &pairing {
                    crate::tunnel_cli::pairing::print_pairing_for_terminal(pair);
                    println!("  Pairing QR PNG : {}", handout.pair_qr_png_file.display());
                }
                if let (Some(code), Some(display)) = (&pair_code, &code_display) {
                    println!();
                    println!(
                        "  {}",
                        relay_pair::pair_code_banner(
                            display,
                            code.valid_secs(relay_pair::unix_millis_now())
                        )
                    );
                    println!("  {}", relay_pair::pair_code_hint(&code.host_pair_slot));
                    println!();
                }
                let _ = std::io::stdout().flush();
                let _ = std::io::stderr().flush();
            }
            if let Some(ref mut d) = code_display {
                xcloom_core::edge_tunnel::zeroize_string(d);
            }
            // No local hub in relay mode: a structural edit is re-signed here and uploaded to the
            // relay under a new OTA link.
            let relay_full_ota = crate::preview_live::upgrade::LiveFullOtaUpgradeConfig {
                target: crate::preview_live::upgrade::FullOtaTarget::Relay(Arc::new(
                    super::RelayFullOta {
                        resign: PreviewResignContext {
                            stage_dir: stage_root.clone(),
                            team_id: effective_team_id.clone(),
                            bundle_id_suffix: opts.bundle_id_suffix.clone(),
                            entitlements_policy,
                            profile_path: prof_path.clone(),
                            extra_profile_paths: extension_profiles.clone(),
                            runtime_dylibs: runtime_dylibs.clone(),
                            include_overlay,
                            tunnel_pairing_plist: tunnel_pairing_plist.clone(),
                            signing_material: match &signing_backend {
                                PreviewSigningBackend::Pure(mat) => mat.clone(),
                                PreviewSigningBackend::MacOsKeychain(_) => SigningMaterial::AdHoc,
                            },
                            keychain_plan: match &signing_backend {
                                PreviewSigningBackend::Pure(_) => None,
                                PreviewSigningBackend::MacOsKeychain(plan) => {
                                    Some((**plan).clone())
                                }
                            },
                            device_udid: opts.device_udid.clone(),
                            allowed_targets: BTreeMap::from([(
                                "default".to_string(),
                                canonical_src_app.clone(),
                            )]),
                        },
                        relay_api_base: api_base.to_string(),
                        public_base_url: public_base_url.clone(),
                        relay_token: relay_token.to_string(),
                        version: orig_ver.clone(),
                        ttl_secs: PREVIEW_CLAIM_TTL.as_secs(),
                        pair_claim_id: pair_code.as_ref().and(pair_claim_id.clone()),
                    },
                )),
                registered_app_path: canonical_src_app.clone(),
                target_id: "default".to_string(),
                branch_id: None,
                rebuild_spec: opts.target.is_none().then(|| {
                    crate::preview_live::upgrade::PreviewRebuildSpec {
                        repo_dir: super::source_app::preview_project_dir(&opts.repo),
                        staged_source_tags_dir: source_tags_stage
                            .as_ref()
                            .map(|s| s.staged_repo_dir.clone()),
                        scheme: opts.scheme.clone(),
                        team_id: effective_team_id.clone(),
                        adhoc_inspect: resolved_adhoc_inspect,
                        quiet: opts.json,
                    }
                }),
                allow_repackage_without_rebuild: false,
            };
            drop(pair_code);
            let device_label = opts
                .device_udid
                .clone()
                .unwrap_or_else(|| "paired iOS device".to_string());
            let (live_mat, live_keychain_sha1) = match &signing_backend {
                PreviewSigningBackend::Pure(mat) => (mat.clone(), None),
                PreviewSigningBackend::MacOsKeychain(plan) => {
                    (SigningMaterial::AdHoc, Some(plan.identity.sha1_hex.clone()))
                }
            };
            let params = crate::preview_live::LivePreviewSessionParams {
                repo_dir: live_watch_dir(opts),
                scheme: opts.scheme.clone(),
                bundle_id: sbs_rep.bundle_id,
                device_label,
                tunnel_url: public_base_url,
                team_id: effective_team_id,
                signing_material: live_mat,
                keychain_identity_sha1: live_keychain_sha1,
                tunnel_client,
                device_gate: crate::preview_live::LiveDeviceGate {
                    room_id: room_id.clone().unwrap_or_default(),
                    accept_device: opts.accept_device.clone(),
                    state_paths: preview_room_state_paths(&stage_root),
                    active_room_id: None,
                },
                cloudflared: None,
                startup_warning: host_tx_warning.clone(),
                artifacts_dir: None,
                source_tags_staged_repo: source_tags_stage
                    .as_ref()
                    .map(|s| s.staged_repo_dir.clone()),
                full_ota_upgrade: Some(relay_full_ota),
                debounce_ms: opts.debounce_ms,
                max_consecutive_failures: opts.max_failures,
                once: opts.once,
                manual_apply: opts.manual_apply,
                output: crate::preview_live::LiveOutput::for_json(opts.json),
                stop_rx: None,
                on_feedback: opts.on_feedback.clone(),
                device_udid: opts.device_udid.clone(),
                session_lock: eager_session_lock.take(),
            };
            if background_for_mcp {
                spawn_mcp_live_session(
                    params,
                    cap_token.clone(),
                    0,
                    Box::new(temp_holder),
                    None,
                    &mut report,
                )?;
            } else {
                let summary = Box::pin(crate::preview_live::run_live_preview_loop(params)).await?;
                apply_live_summary_to_report(&mut report, &summary, opts.once)?;
            }
        }
        return Ok(report);
    }

    let claim_token = generate_capability_token_hex();
    let ipa_token = generate_capability_token_hex();
    let (install_url, manifest_url, itms_services_url) =
        build_single_claim_urls(&public_base_url, &claim_token)?;

    let manifest_bytes = generate_ota_manifest_plist(
        &format!("{public_base_url}/ipa/{ipa_token}/app.ipa"),
        &sbs_rep.bundle_id,
        &orig_ver,
        &sbs_rep.display_name,
    )?;
    write_private_file_0600(&stage_root.join("manifest.plist"), &manifest_bytes)?;

    let qr = hub::write_preview_qr_artifacts(&stage_root, &install_url)?;

    if is_prepare_only {
        let report = json!({
            "ok": true,
            "status": "prepared",
            "original_bundle_id": sbs_rep.original_bundle_id,
            "bundle_id": sbs_rep.bundle_id,
            "display_name": sbs_rep.display_name,
            "version": orig_ver,
            "team_id": effective_team_id,
            "injected_runtime_dylib": sbs_rep.injected_runtime_dylib,
            "injected_runtime_dylibs": sbs_rep.injected_runtime_dylib_names,
            "no_overlay": opts.no_overlay,
            "dev_app_path": dst_app,
            "ipa_path": ipa_path,
            "host_room_key_path": host_room_key_path,
            "public_https_url": public_base_url,
            "install_url": install_url,
            "manifest_url": manifest_url,
            "itms_services_url": itms_services_url,
            "single_claim": true,
            "room_id": room_id,
            "pairing": pairing_report,
            "qr_version": qr.version,
            "qr_utf8": qr.utf8,
            "qr_svg": qr.svg,
            "qr_svg_path": qr.svg_path,
            "qr_png_path": qr.png_path,
            "installability": installability,
            "entitlement_changes": sbs_rep.entitlement_changes,
            "host_tx_slots": host_tx_check,
            "source_tags": source_tags_stage,
            "warnings": warnings,
        });
        write_private_file_0600(
            &stage_root.join("preview-report.json"),
            &serde_json::to_vec_pretty(&report)?,
        )?;
        return Ok(report);
    }

    let upgrade_control_path = stage_root.join("upgrade-control.json");
    let local_upgrade_url = format!("http://127.0.0.1:{live_local_port}/v1/preview/needs-full-ota");
    write_private_file_0600(
        &upgrade_control_path,
        &serde_json::to_vec_pretty(&json!({
            "endpoint": "/v1/preview/needs-full-ota",
            "local_url": local_upgrade_url,
            "upgrade_token": upgrade_token,
            "registered_targets": ["default"],
        }))?,
    )?;

    let mut report = json!({
        "ok": true,
        "status": "serving",
        "original_bundle_id": sbs_rep.original_bundle_id,
        "bundle_id": sbs_rep.bundle_id,
        "display_name": sbs_rep.display_name,
        "version": orig_ver,
        "team_id": effective_team_id,
        "injected_runtime_dylib": sbs_rep.injected_runtime_dylib,
        "injected_runtime_dylibs": sbs_rep.injected_runtime_dylib_names,
        "no_overlay": opts.no_overlay,
        "dev_app_path": dst_app,
        "ipa_path": ipa_path,
        "host_room_key_path": host_room_key_path,
        "upgrade_control_path": upgrade_control_path,
        "needs_full_ota_url": local_upgrade_url,
        "upgrade_token": upgrade_token,
        "public_https_url": public_base_url,
        "install_url": install_url,
        "manifest_url": manifest_url,
        "itms_services_url": itms_services_url,
        "single_claim": true,
        "room_id": room_id,
        "pairing": pairing_report,
        "qr_version": qr.version,
        "qr_utf8": qr.utf8,
        "qr_svg": qr.svg,
        "qr_svg_path": qr.svg_path,
        "qr_png_path": qr.png_path,
        "installability": installability,
        "entitlement_changes": sbs_rep.entitlement_changes,
        "host_tx_slots": host_tx_check,
        "source_tags": source_tags_stage,
        "warnings": warnings,
    });
    write_private_file_0600(
        &stage_root.join("preview-report.json"),
        &serde_json::to_vec_pretty(&report)?,
    )?;

    let live_team_id = effective_team_id.clone();
    let (live_sign_mat, live_keychain_sha1) = match &signing_backend {
        PreviewSigningBackend::Pure(mat) => (mat.clone(), None),
        PreviewSigningBackend::MacOsKeychain(plan) => {
            (SigningMaterial::AdHoc, Some(plan.identity.sha1_hex.clone()))
        }
    };
    let live_bundle_id = sbs_rep.bundle_id.clone();
    let live_tunnel_url = public_base_url.clone();
    let live_room_id = room_id.clone();
    let live_state_paths = preview_room_state_paths(&stage_root);
    let registered_src_app_for_upgrade = canonical_src_app.clone();

    if let Ok(mut guard) = shared_slot.lock() {
        *guard = PreviewClaimSlot {
            claim_token: claim_token.clone(),
            claimed: false,
            claimed_at: None,
            ipa_retired: false,
            ipa_size,
            downloaded_ranges: Vec::new(),
            expires_at: Instant::now() + PREVIEW_CLAIM_TTL,
            artifact: OtaArtifact {
                token: ipa_token,
                ipa_path,
                bundle_id: sbs_rep.bundle_id,
                version: orig_ver,
                title: sbs_rep.display_name,
                ..Default::default()
            },
            public_base_url,
        };
    }
    let mut allowed_targets = BTreeMap::new();
    allowed_targets.insert("default".to_string(), canonical_src_app);
    let (resign_mat, resign_kc) = match signing_backend {
        PreviewSigningBackend::Pure(mat) => (mat, None),
        PreviewSigningBackend::MacOsKeychain(plan) => (SigningMaterial::AdHoc, Some(*plan)),
    };
    let _ = shared_resign_ctx.set(PreviewResignContext {
        stage_dir: stage_root,
        team_id: effective_team_id,
        bundle_id_suffix: opts.bundle_id_suffix.clone(),
        entitlements_policy,
        profile_path: prof_path,
        extra_profile_paths: extension_profiles.clone(),
        runtime_dylibs,
        include_overlay,
        tunnel_pairing_plist,
        signing_material: resign_mat,
        keychain_plan: resign_kc,
        device_udid: opts.device_udid.clone(),
        allowed_targets,
    });

    // The live loop's parameters, built once for the foreground CLI and for an MCP session
    // that runs in the background.
    let mut cf_guard = cf_guard;
    let live_params = match (opts.live, live_tunnel_client) {
        (true, Some(tunnel_client)) => {
            let device_label = opts
                .device_udid
                .clone()
                .unwrap_or_else(|| "paired iOS device".to_string());
            Some(crate::preview_live::LivePreviewSessionParams {
                repo_dir: live_watch_dir(opts),
                scheme: opts.scheme.clone(),
                bundle_id: live_bundle_id,
                device_label,
                tunnel_url: live_tunnel_url,
                team_id: live_team_id.clone(),
                signing_material: live_sign_mat,
                keychain_identity_sha1: live_keychain_sha1,
                tunnel_client,
                device_gate: crate::preview_live::LiveDeviceGate {
                    room_id: live_room_id.unwrap_or_default(),
                    accept_device: opts.accept_device.clone(),
                    state_paths: live_state_paths,
                    active_room_id: local_room_active_id,
                },
                cloudflared: cf_guard.take(),
                startup_warning: host_tx_warning,
                artifacts_dir: None,
                source_tags_staged_repo: source_tags_stage
                    .as_ref()
                    .map(|s| s.staged_repo_dir.clone()),
                full_ota_upgrade: Some(crate::preview_live::upgrade::LiveFullOtaUpgradeConfig {
                    target: crate::preview_live::upgrade::FullOtaTarget::LocalHub {
                        upgrade_url: local_upgrade_url,
                        upgrade_token: upgrade_token.clone(),
                    },
                    registered_app_path: registered_src_app_for_upgrade,
                    target_id: "default".to_string(),
                    branch_id: None,
                    rebuild_spec: opts.target.is_none().then(|| {
                        crate::preview_live::upgrade::PreviewRebuildSpec {
                            repo_dir: super::source_app::preview_project_dir(&opts.repo),
                            staged_source_tags_dir: source_tags_stage
                                .as_ref()
                                .map(|s| s.staged_repo_dir.clone()),
                            scheme: opts.scheme.clone(),
                            team_id: live_team_id.clone(),
                            adhoc_inspect: resolved_adhoc_inspect,
                            quiet: opts.json,
                        }
                    }),
                    allow_repackage_without_rebuild: false,
                }),
                debounce_ms: opts.debounce_ms,
                max_consecutive_failures: opts.max_failures,
                once: opts.once,
                manual_apply: opts.manual_apply,
                output: crate::preview_live::LiveOutput::for_json(opts.json),
                stop_rx: None,
                on_feedback: opts.on_feedback.clone(),
                device_udid: opts.device_udid.clone(),
                session_lock: eager_session_lock.take(),
            })
        }
        _ => None,
    };
    if background_for_mcp {
        if let Some(params) = live_params {
            let hub = live_srv_stop_tx.take().zip(live_srv_task.take());
            spawn_mcp_live_session(
                params,
                claim_token.clone(),
                live_local_port,
                Box::new((temp_holder, cf_guard, local_room_guard)),
                hub,
                &mut report,
            )?;
            return Ok(report);
        }
        if let Some(srv_task) = live_srv_task.take() {
            let stop_tx = live_srv_stop_tx.take();
            let bg_room_guard = local_room_guard.take();
            let sup = tokio::spawn(async move {
                let _keep_tmp = temp_holder;
                let _keep_cf = cf_guard;
                let _keep_local_room = bg_room_guard;
                let _ = srv_task.await;
            });
            register_mcp_active_service(McpActiveService {
                kind: "ota",
                id: claim_token,
                local_port: live_local_port,
                stop_tx,
                task: sup,
            });
        }
        return Ok(report);
    }

    if opts.json {
        if opts.live {
            let ready = hub::build_live_ready_json_event(&report, None);
            crate::emit_json_line(serde_json::to_string(&ready)?);
            let _ = std::io::stdout().flush();
        } else {
            crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            let _ = std::io::stdout().flush();
        }
    } else {
        println!(
            "XCLoom Preview ready: {} ({})",
            report["display_name"].as_str().unwrap_or(""),
            report["bundle_id"].as_str().unwrap_or("")
        );
        println!(
            "  Install Page   : {}",
            report["install_url"].as_str().unwrap_or("")
        );
        if let Some(p) = report["qr_png_path"].as_str() {
            println!("  Install QR PNG : {p}");
        }
        println!(
            "  OTA Link       : {}",
            report["itms_services_url"].as_str().unwrap_or("")
        );
        println!("\n{}", report["qr_utf8"].as_str().unwrap_or(""));
        if let Some((pair, handout)) = &pairing {
            crate::tunnel_cli::pairing::print_pairing_for_terminal(pair);
            println!("  Pairing QR PNG : {}", handout.pair_qr_png_file.display());
        }
    }

    let mut live_cf = cf_guard;
    let _keep_tmp = temp_holder;
    let _keep_local_room = local_room_guard;
    if opts.live {
        if let Some(params) = live_params {
            let summary = Box::pin(crate::preview_live::run_live_preview_loop(params)).await?;
            apply_live_summary_to_report(&mut report, &summary, opts.once)?;
        }
    } else {
        // The install link only works while cloudflared runs: stop with an error if it exits.
        let cf_death = tokio::select! {
            _ = once_notify.notified(), if opts.once => None,
            _ = crate::tunnel_cli::wait_for_shutdown_signal() => None,
            r = crate::tunnel_cli::wait_for_cloudflared_exit(&mut live_cf) => Some(r),
        };
        if let Some(reason) = cf_death {
            if let Some(tx) = live_srv_stop_tx.take() {
                let _ = tx.send(());
            }
            bail!("XCLOOM-TUNNEL-CLOUDFLARED-EXITED: {reason}; the install link no longer works");
        }
    }
    drop(live_cf);
    if let Some(tx) = live_srv_stop_tx.take() {
        let _ = tx.send(());
    }
    if let Some(t) = live_srv_task.take() {
        let _ = t.await;
    }

    Ok(report)
}
