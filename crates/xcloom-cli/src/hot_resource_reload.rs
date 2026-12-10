//! Shared C-1 incremental resource hot-reload planner, cumulative `resource_stack_full` recovery,
//! and delivery helper for `xcloom hot --reload` / `--hook`, `xcloom dev`, and `xcloom preview --live`.

use crate::hot_reload_cli::{
    capture_screenshot_and_visible_text, resolve_app_or_exec_uuid, resolve_loopback_token,
    update_hot_session_state_locked, HotReloadRequest, HotReloadResponse, HotSessionState,
};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use xcloom_core::config::ApplePlatform;
use xcloom_core::diagnostics::CompilerDiagnostic;
use xcloom_core::edge_tunnel::RESOURCE_STACK_FULL_ERROR_KIND;
use xcloom_direct::{
    plan_and_build_direct_resource_patch, probe_macos_direct_toolchain, DirectResourceChangeFile,
    DirectResourceHotOutcome, DirectResourceHotRequest,
};
use xcloom_pack::resource_patch::BlockingResourceChange;

fn round_ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1000.0 * 10.0).round() / 10.0
}

pub(crate) fn format_blocking_reasons(blocking: &[BlockingResourceChange]) -> String {
    blocking
        .iter()
        .map(|b| format!("{:?} ({}): {}", b.reason, b.rel_path, b.detail))
        .collect::<Vec<_>>()
        .join("; ")
}

/// True when a device error string or JSON receipt reports `resource_stack_full`.
pub(crate) fn is_resource_stack_full_error(msg: &str) -> bool {
    msg.contains(RESOURCE_STACK_FULL_ERROR_KIND)
}

/// True when a JSON HTTP/tunnel receipt explicitly reports `error_kind == "resource_stack_full"`.
pub(crate) fn is_resource_stack_full_receipt(receipt: &serde_json::Value) -> bool {
    receipt["error_kind"].as_str() == Some(RESOURCE_STACK_FULL_ERROR_KIND)
        || receipt["error"]
            .as_str()
            .is_some_and(is_resource_stack_full_error)
}

/// Merge a batch of resource changes into the session-wide `path -> is_deletion` map and return a
/// deterministic cumulative `Vec<DirectResourceChangeFile>` (re-checking on-disk existence so a
/// re-created path is never treated as a stale deletion).
pub(crate) fn cumulative_session_resource_changes(
    session_modified: &BTreeMap<PathBuf, bool>,
    current_changes: &[DirectResourceChangeFile],
) -> Vec<DirectResourceChangeFile> {
    let mut merged = session_modified.clone();
    for ch in current_changes {
        merged.insert(ch.path.clone(), ch.is_deletion);
    }
    merged
        .into_keys()
        .map(|path| {
            let is_deletion = !path.exists();
            DirectResourceChangeFile {
                path,
                is_deletion,
                previous_xcstrings_json: None,
            }
        })
        .collect()
}

/// Validate a JSON/loopback resource overlay reset receipt (`ok == true && persisted_clear == true`).
pub(crate) fn verify_reset_resources_receipt(receipt: &serde_json::Value) -> Result<()> {
    let ok = receipt["ok"].as_bool() == Some(true);
    let persisted_clear = receipt["persisted_clear"]
        .as_bool()
        .or_else(|| receipt["device_ack"]["persisted_clear"].as_bool())
        == Some(true);
    if !ok || !persisted_clear {
        bail!(
            "device did not confirm persisted resource overlay reset (ok={ok}, persisted_clear={persisted_clear}): {receipt}"
        );
    }
    Ok(())
}

/// Result of pushing a cumulative `XCLRP1` bundle during `resource_stack_full` recovery.
pub(crate) enum StackFullPushResult<T> {
    Applied(T),
    StackFull,
}

/// Canonical outcome of recovering from a device `resource_stack_full` rejection.
pub(crate) enum StackFullRecoveryOutcome<T> {
    /// Device overlay was reset and the cumulative patch was applied live.
    Recovered {
        applied: T,
        wire_bundle_bytes: Vec<u8>,
        updated_count: usize,
        deleted_count: usize,
    },
    /// Recovery cannot complete safely; caller MUST escalate directly to full rebuild (and NEVER
    /// retry only the last single file).
    EscalateFullRebuild {
        reason: String,
        blocking: Vec<BlockingResourceChange>,
        /// True when `reset` had already been sent before the cumulative push failed.
        reset_sent: bool,
    },
}

/// Transport adapter for [`recover_from_resource_stack_full`] (implemented for `xcloom hot`,
/// `xcloom dev`, and `xcloom preview --live` without `RefCell` interior mutability across awaits).
pub(crate) trait ResourceStackRecoveryTransport {
    type Applied;

    fn reset_resources(&mut self) -> impl std::future::Future<Output = Result<()>>;

    fn push_cumulative(
        &mut self,
        wire_bundle_bytes: &[u8],
    ) -> impl std::future::Future<Output = Result<StackFullPushResult<Self::Applied>>>;
}

/// Single canonical `resource_stack_full` recovery state machine shared by `xcloom hot`,
/// `xcloom dev`, and `xcloom preview --live`:
/// 1. Refuse to reset unless session-wide resource history is tracked and non-empty.
/// 2. Build and size-check the cumulative patch BEFORE sending `reset`.
/// 3. Send `reset` (transport must verify `ok == true && persisted_clear == true`).
/// 4. Push the cumulative bundle; any failure after `reset` escalates directly to full rebuild.
pub(crate) async fn recover_from_resource_stack_full<Tr, BuildFut>(
    transport: &mut Tr,
    session_tracked: bool,
    session_modified: &BTreeMap<PathBuf, bool>,
    current_changes: &[DirectResourceChangeFile],
    build_cumulative: impl FnOnce(Vec<DirectResourceChangeFile>) -> BuildFut,
) -> StackFullRecoveryOutcome<Tr::Applied>
where
    Tr: ResourceStackRecoveryTransport,
    BuildFut: std::future::Future<Output = Result<DirectResourceHotOutcome>>,
{
    if !session_tracked || session_modified.is_empty() {
        return StackFullRecoveryOutcome::EscalateFullRebuild {
            reason: "device resource overlay stack is full, and complete session resource history is unavailable to rebuild a cumulative patch safely; full rebuild required".into(),
            blocking: Vec::new(),
            reset_sent: false,
        };
    }
    let cumulative = cumulative_session_resource_changes(session_modified, current_changes);
    if cumulative.is_empty() {
        return StackFullRecoveryOutcome::EscalateFullRebuild {
            reason: "device resource overlay stack is full, and session has no tracked resource changes to compact; full rebuild required".into(),
            blocking: Vec::new(),
            reset_sent: false,
        };
    }

    let (wire_bundle_bytes, updated_count, deleted_count) = match build_cumulative(cumulative).await
    {
        Ok(DirectResourceHotOutcome::PatchReady {
            wire_bundle_bytes,
            updated_count,
            deleted_count,
            ..
        }) => {
            if wire_bundle_bytes.len() as u64
                > xcloom_pack::resource_patch::MAX_RESOURCE_STACK_BYTES
            {
                return StackFullRecoveryOutcome::EscalateFullRebuild {
                    reason: format!(
                        "cumulative resource patch ({} bytes) exceeds device stack budget ({} bytes); full rebuild required",
                        wire_bundle_bytes.len(),
                        xcloom_pack::resource_patch::MAX_RESOURCE_STACK_BYTES
                    ),
                    blocking: Vec::new(),
                    reset_sent: false,
                };
            }
            (wire_bundle_bytes, updated_count, deleted_count)
        }
        Ok(DirectResourceHotOutcome::RequiresFullRebuild { blocking }) => {
            return StackFullRecoveryOutcome::EscalateFullRebuild {
                reason: format!(
                    "cumulative recovery patch requires full rebuild: {}",
                    format_blocking_reasons(&blocking)
                ),
                blocking,
                reset_sent: false,
            };
        }
        Err(err) => {
            return StackFullRecoveryOutcome::EscalateFullRebuild {
                reason: format!(
                    "building cumulative recovery resource patch failed before reset: {err:#}"
                ),
                blocking: Vec::new(),
                reset_sent: false,
            };
        }
    };

    // Once reset sending is attempted, treat ANY error (including timeout / broken pipe) as
    // `reset_sent: true` because the device may already have cleared its overlay stack!
    if let Err(err) = transport.reset_resources().await {
        return StackFullRecoveryOutcome::EscalateFullRebuild {
            reason: format!("resource stack reset failed ({err:#}); full rebuild required"),
            blocking: Vec::new(),
            reset_sent: true,
        };
    }

    match transport.push_cumulative(&wire_bundle_bytes).await {
        Ok(StackFullPushResult::Applied(applied)) => StackFullRecoveryOutcome::Recovered {
            applied,
            wire_bundle_bytes,
            updated_count,
            deleted_count,
        },
        Ok(StackFullPushResult::StackFull) => StackFullRecoveryOutcome::EscalateFullRebuild {
            reason: "cumulative resource patch still exceeds device stack cap after reset; full rebuild required".into(),
            blocking: Vec::new(),
            reset_sent: true,
        },
        Err(err) => StackFullRecoveryOutcome::EscalateFullRebuild {
            reason: format!(
                "device resource stack was reset, then pushing the cumulative patch failed ({err:#}); full rebuild required to restore consistency"
            ),
            blocking: Vec::new(),
            reset_sent: true,
        },
    }
}

/// Canonical single helper that loads `<work_dir>/hot-index.json`, probes the macOS Direct
/// toolchain for `platform`, attaches prior `.xcstrings` snapshots, and calls
/// [`xcloom_direct::plan_and_build_direct_resource_patch`].
pub(crate) fn build_direct_resource_patch_from_work_dir(
    work_dir: &Path,
    platform_str: &str,
    generation: u64,
    baseline_code_uuid: &str,
    changes: &[DirectResourceChangeFile],
    previous_xcstrings: &BTreeMap<PathBuf, Vec<u8>>,
    developer_dir: Option<&Path>,
) -> Result<DirectResourceHotOutcome> {
    let hot_index = xcloom_direct::read_hot_index_json(&work_dir.join("hot-index.json"))?;
    let apple_plat: ApplePlatform = platform_str.parse().or_else(|_| {
        ApplePlatform::from_sdk_platform_name(platform_str)
            .ok_or_else(|| anyhow::anyhow!("unsupported platform '{platform_str}'"))
    })?;
    let toolchain = probe_macos_direct_toolchain(apple_plat, developer_dir)?;
    let enriched: Vec<DirectResourceChangeFile> = changes
        .iter()
        .map(|c| {
            let prev = c.previous_xcstrings_json.clone().or_else(|| {
                previous_xcstrings
                    .get(&c.path)
                    .and_then(|bytes| std::str::from_utf8(bytes).ok().map(String::from))
            });
            DirectResourceChangeFile {
                path: c.path.clone(),
                is_deletion: c.is_deletion,
                previous_xcstrings_json: prev,
            }
        })
        .collect();
    let cache_dir = xcloom_core::cache_root::cache_root().join("direct-cache");
    let staging_dir =
        tempfile::tempdir().context("creating temporary resource patch staging dir")?;
    plan_and_build_direct_resource_patch(&DirectResourceHotRequest {
        hot_index: &hot_index,
        toolchain: &toolchain,
        cache_dir: &cache_dir,
        generation: generation.max(1),
        baseline_code_uuid,
        changes: &enriched,
        out_dir: staging_dir.path(),
    })
}

/// Resolve the baseline Mach-O `LC_UUID` string for a Direct Engine hot-reload target from the
/// active session's `.app` bundle or `<work_dir>/hot-index.json`. Fails closed if unavailable.
pub(crate) fn resolve_baseline_code_uuid(
    work_dir: &Path,
    platform: &str,
    session_app_path: Option<&Path>,
) -> Result<String> {
    if let Some(app_p) = session_app_path
        && let Some(uuid) = resolve_app_or_exec_uuid(app_p)
    {
        return Ok(uuid.as_str().to_string());
    }
    let index_path = work_dir.join("hot-index.json");
    let index = xcloom_direct::read_hot_index_json(&index_path)?;
    let target = index
        .targets
        .iter()
        .filter(|t| t.platform.eq_ignore_ascii_case(platform))
        .find(|t| !t.is_appex && !t.is_local_spm)
        .or_else(|| {
            index
                .targets
                .iter()
                .find(|t| !t.is_appex && !t.is_local_spm)
        })
        .with_context(|| {
            format!(
                "no app target found in {} for platform '{platform}'",
                index_path.display()
            )
        })?;
    if !target.app_bundle_path.as_os_str().is_empty()
        && let Some(uuid) = resolve_app_or_exec_uuid(&target.app_bundle_path)
    {
        return Ok(uuid.as_str().to_string());
    }
    if !target.executable_path.as_os_str().is_empty()
        && let Some(uuid) = resolve_app_or_exec_uuid(&target.executable_path)
    {
        return Ok(uuid.as_str().to_string());
    }
    bail!(
        "could not resolve baseline Mach-O LC_UUID for target '{}' from {}",
        target.target_name,
        index_path.display()
    )
}

/// Allocate the next monotonic resource-patch generation for `xcloom hot --reload` / `--hook`,
/// reading both `HotSessionState.resource_patch_gen` and `<work_dir>/.resource_patch_gen`.
fn next_monotonic_resource_generation(work_dir: &Path, session: Option<&HotSessionState>) -> u64 {
    let sess_gen = session.map_or(0, |s| s.resource_patch_gen);
    let file_gen = xcloom_core::fs_safe::read_bounded_regular_bytes(
        &work_dir.join(".resource_patch_gen"),
        64,
        Some(work_dir),
    )
    .ok()
    .and_then(|b| {
        std::str::from_utf8(&b)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
    })
    .unwrap_or(0);
    sess_gen.max(file_gen).saturating_add(1).max(1)
}

fn persist_resource_generation_and_modified(
    repo_real: &Path,
    work_dir: &Path,
    has_session: bool,
    generation: u64,
    file_path: &Path,
    is_deletion: bool,
) {
    let _ = xcloom_core::fs_safe::atomic_write_bytes(
        &work_dir.join(".resource_patch_gen"),
        generation.to_string().as_bytes(),
    );
    if has_session {
        update_hot_session_state_locked(repo_real, |next| {
            next.resource_patch_gen = next.resource_patch_gen.max(generation);
            next.session_modified_resources
                .insert(file_path.to_path_buf(), is_deletion);
            next.needs_cumulative_repush = false;
        });
    }
}

/// Target coordinates for clearing persisted resource overlays around `xcloom hot` fallback rebuilds.
pub(crate) struct HotFallbackResetTarget<'a> {
    pub(crate) req: &'a HotReloadRequest,
    pub(crate) repo_real: &'a Path,
    pub(crate) platform: &'a str,
    pub(crate) udid: Option<&'a str>,
    pub(crate) hot_port: u16,
    pub(crate) session: Option<&'a HotSessionState>,
}

/// Best-effort overlay reset for `xcloom hot` fallback incremental rebuilds (with a single shared
/// deadline across retries so fallback rebuild never hangs unboundedly).
pub(crate) async fn reset_hot_resources_for_fallback(
    target: &HotFallbackResetTarget<'_>,
    budget: Duration,
    max_attempts: usize,
) -> Result<()> {
    let is_ios_device = target.platform.eq_ignore_ascii_case("ios")
        || target.platform.eq_ignore_ascii_case("iphoneos");
    let deadline = Instant::now() + budget;
    let mut last_err = anyhow::anyhow!("resource overlay reset budget exhausted");
    for attempt in 0..max_attempts.max(1) {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if attempt > 0 {
            tokio::time::sleep(remaining.min(Duration::from_millis(350))).await;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        let attempt_res = if is_ios_device {
            let room = target
                .req
                .device_tunnel
                .room_id
                .clone()
                .or_else(|| target.session.and_then(|s| s.room_id.clone()));
            let Some(room) = room.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                return Err(anyhow::anyhow!(
                    "missing tunnel room for fallback resource overlay reset"
                ));
            };
            let paths = crate::tunnel_cli::TunnelStatePaths::home();
            let opts = crate::tunnel_cli::TunnelPushOptions {
                room_id: Some(room.to_string()),
                accept_device: target.req.device_tunnel.accept_device.clone(),
                ..Default::default()
            };
            let no_prompt = |_: &str, _: &str| None;
            match tokio::time::timeout(
                remaining,
                crate::tunnel_cli::reset_resources_over_tunnel_with(
                    &opts,
                    &paths,
                    Some(remaining),
                    &no_prompt,
                ),
            )
            .await
            {
                Ok(Ok(v)) => verify_reset_resources_receipt(&v),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(anyhow::anyhow!(
                    "fallback resource overlay reset timed out after {} ms",
                    budget.as_millis()
                )),
            }
        } else {
            let hot_port = target.hot_port;
            let tok = resolve_loopback_token(hot_port, Some(target.repo_real), target.udid);
            match tokio::time::timeout(
                remaining,
                tokio::task::spawn_blocking(move || {
                    xcloom_canvas::hot_reload::send_loopback_reset_resources_request_with_token(
                        hot_port,
                        tok.as_deref(),
                    )
                }),
            )
            .await
            {
                Ok(Ok(Ok(receipt))) => verify_reset_resources_receipt(&receipt),
                Ok(Ok(Err(e))) => Err(e),
                Ok(Err(e)) => Err(anyhow::anyhow!("joining loopback reset task: {e}")),
                Err(_) => Err(anyhow::anyhow!(
                    "fallback loopback resource overlay reset timed out after {} ms",
                    budget.as_millis()
                )),
            }
        };
        match attempt_res {
            Ok(()) => return Ok(()),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// Outcome of one `xcloom hot --reload` / `--hook` C-1 resource reload attempt.
pub(crate) enum HotResourceReloadStep {
    /// Complete response ready to return to the caller.
    Respond(Box<HotReloadResponse>),
    /// Caller should trigger `run_fallback_incremental_rebuild` with these diagnostics.
    FallbackRebuild(Vec<CompilerDiagnostic>),
}

impl HotResourceReloadStep {
    fn respond(resp: HotReloadResponse) -> Self {
        Self::Respond(Box::new(resp))
    }
}

fn resource_error_response(
    req: &HotReloadRequest,
    started: Instant,
    requires_full_rebuild: bool,
    reason: String,
    diagnostics: Vec<CompilerDiagnostic>,
    compiled_files: Vec<PathBuf>,
) -> HotResourceReloadStep {
    HotResourceReloadStep::respond(HotReloadResponse {
        requires_full_rebuild,
        ok: req.hook,
        ms: round_ms(started.elapsed()),
        screenshot_path: None,
        visible_text: Vec::new(),
        diagnostics,
        fallback_rebuilt: false,
        skipped: false,
        reason: Some(reason),
        reloaded: Some(false),
        rebound_swift: None,
        rebound_objc: None,
        rebound_symbols: None,
        dylib_path: None,
        module_name: None,
        compiled_files,
        install_mode: None,
    })
}

pub(crate) struct HotResourceReloadCtx<'a> {
    pub(crate) req: &'a HotReloadRequest,
    pub(crate) repo_real: &'a Path,
    pub(crate) work_dir: &'a Path,
    pub(crate) file_path: &'a Path,
    pub(crate) effective_platform: &'a str,
    pub(crate) effective_udid: Option<&'a str>,
    pub(crate) effective_hot_port: u16,
    pub(crate) session: Option<&'a HotSessionState>,
    pub(crate) allow_fallback: bool,
    pub(crate) started: Instant,
}

enum HotResourceDeliveryOutcome {
    Applied,
    StackFull,
}

async fn deliver_hot_resource_bundle(
    ctx: &HotResourceReloadCtx<'_>,
    is_ios_device: bool,
    wire_bundle_bytes: &[u8],
) -> Result<HotResourceDeliveryOutcome> {
    if is_ios_device {
        let room = ctx
            .req
            .device_tunnel
            .room_id
            .clone()
            .or_else(|| ctx.session.and_then(|s| s.room_id.clone()));
        let Some(room) = room.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            bail!(
                "XCLOOM-HOT-DEVICE-UNSUPPORTED: platform=ios delivers resource patches over an E2EE tunnel room; run `xcloom dev --device tunnel --cloudflare` or pass `--room-id`"
            );
        };
        let paths = crate::tunnel_cli::TunnelStatePaths::home();
        if let Some(url) = crate::tunnel_cli::saved_room_device_relay_url(&paths, room) {
            crate::tunnel_cli::ensure_device_reachable_relay(&url, "`xcloom hot --platform ios`")?;
        }
        let opts = crate::tunnel_cli::TunnelPushOptions {
            room_id: Some(room.to_string()),
            accept_device: ctx.req.device_tunnel.accept_device.clone(),
            ..Default::default()
        };
        let no_prompt = |_: &str, _: &str| None;
        let confirm: &dyn Fn(&str, &str) -> Option<bool> = if ctx.req.device_tunnel.interactive {
            &crate::tunnel_cli::pairing::tty_confirm_device
        } else {
            &no_prompt
        };
        match crate::tunnel_cli::push_resource_patch_with(
            wire_bundle_bytes,
            &opts,
            &paths,
            Some(xcloom_sim::tunnel_client::DEFAULT_DEVICE_ACK_TIMEOUT),
            confirm,
        )
        .await
        {
            Ok(v) if v["confirmed"].as_bool() == Some(true) => {
                Ok(HotResourceDeliveryOutcome::Applied)
            }
            Ok(v) if is_resource_stack_full_receipt(&v) => {
                Ok(HotResourceDeliveryOutcome::StackFull)
            }
            Ok(_) => bail!("device did not confirm applying the resource patch"),
            Err(err) if is_resource_stack_full_error(&format!("{err:#}")) => {
                Ok(HotResourceDeliveryOutcome::StackFull)
            }
            Err(err) => Err(err),
        }
    } else {
        let tok = resolve_loopback_token(
            ctx.effective_hot_port,
            Some(ctx.repo_real),
            ctx.effective_udid,
        );
        let port = ctx.effective_hot_port;
        let bytes = wire_bundle_bytes.to_vec();
        let receipt = tokio::task::spawn_blocking(move || {
            xcloom_canvas::hot_reload::send_loopback_reload_resources_request_with_token(
                port,
                &bytes,
                tok.as_deref(),
            )
        })
        .await
        .context("joining loopback resource reload task")??;
        if receipt["ok"].as_bool() == Some(true) {
            Ok(HotResourceDeliveryOutcome::Applied)
        } else if is_resource_stack_full_receipt(&receipt) {
            Ok(HotResourceDeliveryOutcome::StackFull)
        } else {
            bail!(
                "XCLoomHotAgent rejected resource patch ({}): {}",
                receipt["error_kind"].as_str().unwrap_or("rejected"),
                receipt["error"]
                    .as_str()
                    .or_else(|| receipt["detail"].as_str())
                    .unwrap_or("unknown error")
            )
        }
    }
}

async fn reset_hot_resources_on_device(
    ctx: &HotResourceReloadCtx<'_>,
    is_ios_device: bool,
) -> Result<()> {
    if is_ios_device {
        let room = ctx
            .req
            .device_tunnel
            .room_id
            .clone()
            .or_else(|| ctx.session.and_then(|s| s.room_id.clone()));
        let Some(room) = room.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            bail!("missing tunnel room for resource stack reset");
        };
        let paths = crate::tunnel_cli::TunnelStatePaths::home();
        let opts = crate::tunnel_cli::TunnelPushOptions {
            room_id: Some(room.to_string()),
            accept_device: ctx.req.device_tunnel.accept_device.clone(),
            ..Default::default()
        };
        let no_prompt = |_: &str, _: &str| None;
        let confirm: &dyn Fn(&str, &str) -> Option<bool> = if ctx.req.device_tunnel.interactive {
            &crate::tunnel_cli::pairing::tty_confirm_device
        } else {
            &no_prompt
        };
        let v = crate::tunnel_cli::reset_resources_over_tunnel_with(
            &opts,
            &paths,
            Some(xcloom_sim::tunnel_client::DEFAULT_DEVICE_ACK_TIMEOUT),
            confirm,
        )
        .await?;
        verify_reset_resources_receipt(&v)?;
        Ok(())
    } else {
        let tok = resolve_loopback_token(
            ctx.effective_hot_port,
            Some(ctx.repo_real),
            ctx.effective_udid,
        );
        let port = ctx.effective_hot_port;
        let receipt = tokio::task::spawn_blocking(move || {
            xcloom_canvas::hot_reload::send_loopback_reset_resources_request_with_token(
                port,
                tok.as_deref(),
            )
        })
        .await
        .context("joining loopback resource reset task")??;
        verify_reset_resources_receipt(&receipt)
    }
}

/// Execute one C-1 resource hot-reload pass for a single edited or deleted resource file in
/// `xcloom hot --reload` / `--hook`.
pub(crate) async fn execute_hot_resource_reload(
    ctx: HotResourceReloadCtx<'_>,
) -> Result<HotResourceReloadStep> {
    let is_ios_device = ctx.effective_platform.eq_ignore_ascii_case("ios")
        || ctx.effective_platform.eq_ignore_ascii_case("iphoneos");
    let baseline_code_uuid = match resolve_baseline_code_uuid(
        ctx.work_dir,
        ctx.effective_platform,
        ctx.session.and_then(|s| s.app_path.as_deref()),
    ) {
        Ok(u) => u,
        Err(err) => {
            let msg = format!("{err:#}");
            let diags = vec![CompilerDiagnostic {
                severity: "error".into(),
                file: Some(ctx.file_path.display().to_string()),
                line: None,
                column: None,
                message: msg.clone(),
                snippet: None,
            }];
            if ctx.allow_fallback && std::env::consts::OS == "macos" {
                return Ok(HotResourceReloadStep::FallbackRebuild(diags));
            }
            return Ok(resource_error_response(
                ctx.req,
                ctx.started,
                true,
                msg,
                diags,
                Vec::new(),
            ));
        }
    };

    let generation = next_monotonic_resource_generation(ctx.work_dir, ctx.session);
    let is_deletion = !ctx.file_path.exists();
    let change = vec![DirectResourceChangeFile {
        path: ctx.file_path.to_path_buf(),
        is_deletion,
        previous_xcstrings_json: None,
    }];
    let needs_cumulative = ctx.session.is_some_and(|s| s.needs_cumulative_repush);
    let effective_changes = if needs_cumulative {
        let session_map = ctx
            .session
            .map(|s| &s.session_modified_resources)
            .filter(|m| !m.is_empty());
        let Some(session_map) = session_map else {
            let msg = "previous resource reset left overlay state requiring cumulative repush, but session history is unavailable; full rebuild required".to_string();
            let diags = vec![CompilerDiagnostic {
                severity: "error".into(),
                file: Some(ctx.file_path.display().to_string()),
                line: None,
                column: None,
                message: msg.clone(),
                snippet: None,
            }];
            if ctx.allow_fallback && std::env::consts::OS == "macos" {
                return Ok(HotResourceReloadStep::FallbackRebuild(diags));
            }
            return Ok(resource_error_response(
                ctx.req,
                ctx.started,
                true,
                msg,
                diags,
                Vec::new(),
            ));
        };
        cumulative_session_resource_changes(session_map, &change)
    } else {
        change.clone()
    };

    let work_dir_owned = ctx.work_dir.to_path_buf();
    let plat_owned = ctx.effective_platform.to_string();
    let dev_dir_owned = ctx.req.developer_dir.clone();
    let baseline_owned = baseline_code_uuid.clone();
    let change_owned = effective_changes;
    let empty_xcstrings = BTreeMap::new();

    let outcome = tokio::task::spawn_blocking(move || {
        build_direct_resource_patch_from_work_dir(
            &work_dir_owned,
            &plat_owned,
            generation,
            &baseline_owned,
            &change_owned,
            &empty_xcstrings,
            dev_dir_owned.as_deref(),
        )
    })
    .await
    .context("joining direct resource patch build task")?;

    match outcome {
        Ok(DirectResourceHotOutcome::RequiresFullRebuild { blocking }) => {
            let msg = format_blocking_reasons(&blocking);
            let diags = vec![CompilerDiagnostic {
                severity: "error".into(),
                file: Some(ctx.file_path.display().to_string()),
                line: None,
                column: None,
                message: msg.clone(),
                snippet: None,
            }];
            if ctx.allow_fallback && std::env::consts::OS == "macos" {
                return Ok(HotResourceReloadStep::FallbackRebuild(diags));
            }
            Ok(resource_error_response(
                ctx.req,
                ctx.started,
                true,
                msg,
                diags,
                Vec::new(),
            ))
        }
        Ok(DirectResourceHotOutcome::PatchReady {
            wire_bundle_bytes, ..
        }) => {
            enum DeliveryPhaseOutcome {
                Applied { final_gen: u64 },
                RequiresFullRebuild { reason: String },
                Failed { err: anyhow::Error },
            }

            let delivery_outcome =
                match deliver_hot_resource_bundle(&ctx, is_ios_device, &wire_bundle_bytes).await {
                    Ok(HotResourceDeliveryOutcome::Applied) => DeliveryPhaseOutcome::Applied {
                        final_gen: generation,
                    },
                    Ok(HotResourceDeliveryOutcome::StackFull) => {
                        let recovery_gen = generation.saturating_add(1);
                        let empty_map = BTreeMap::new();
                        let session_map = ctx
                            .session
                            .map_or(&empty_map, |s| &s.session_modified_resources);
                        let work_dir_c = ctx.work_dir.to_path_buf();
                        let plat_c = ctx.effective_platform.to_string();
                        let dev_dir_c = ctx.req.developer_dir.clone();
                        let base_c = baseline_code_uuid.clone();
                        struct HotCliTransport<'a> {
                            ctx: &'a HotResourceReloadCtx<'a>,
                            is_ios_device: bool,
                        }
                        impl ResourceStackRecoveryTransport for HotCliTransport<'_> {
                            type Applied = ();
                            async fn reset_resources(&mut self) -> Result<()> {
                                reset_hot_resources_on_device(self.ctx, self.is_ios_device).await
                            }
                            async fn push_cumulative(
                                &mut self,
                                wire_bundle_bytes: &[u8],
                            ) -> Result<StackFullPushResult<()>> {
                                match deliver_hot_resource_bundle(
                                    self.ctx,
                                    self.is_ios_device,
                                    wire_bundle_bytes,
                                )
                                .await?
                                {
                                    HotResourceDeliveryOutcome::Applied => {
                                        Ok(StackFullPushResult::Applied(()))
                                    }
                                    HotResourceDeliveryOutcome::StackFull => {
                                        Ok(StackFullPushResult::StackFull)
                                    }
                                }
                            }
                        }
                        let mut transport = HotCliTransport {
                            ctx: &ctx,
                            is_ios_device,
                        };
                        match recover_from_resource_stack_full(
                            &mut transport,
                            ctx.session.is_some(),
                            session_map,
                            &change,
                            |cumulative| async move {
                                let empty_x = BTreeMap::new();
                                tokio::task::spawn_blocking(move || {
                                    build_direct_resource_patch_from_work_dir(
                                        &work_dir_c,
                                        &plat_c,
                                        recovery_gen,
                                        &base_c,
                                        &cumulative,
                                        &empty_x,
                                        dev_dir_c.as_deref(),
                                    )
                                })
                                .await
                                .context("joining cumulative resource patch recovery task")?
                            },
                        )
                        .await
                        {
                            StackFullRecoveryOutcome::Recovered { .. } => {
                                DeliveryPhaseOutcome::Applied {
                                    final_gen: recovery_gen,
                                }
                            }
                            StackFullRecoveryOutcome::EscalateFullRebuild {
                                reason,
                                reset_sent,
                                ..
                            } => {
                                if reset_sent && ctx.session.is_some() {
                                    // Keep `session_modified_resources` (merged with current edit)
                                    // and mark `needs_cumulative_repush = true` so subsequent runs
                                    // NEVER push a single isolated file after an attempted reset.
                                    let path_owned = ctx.file_path.to_path_buf();
                                    update_hot_session_state_locked(ctx.repo_real, |next| {
                                        next.session_modified_resources
                                            .insert(path_owned, is_deletion);
                                        next.needs_cumulative_repush = true;
                                    });
                                }
                                DeliveryPhaseOutcome::RequiresFullRebuild { reason }
                            }
                        }
                    }
                    Err(err) => DeliveryPhaseOutcome::Failed { err },
                };

            match delivery_outcome {
                DeliveryPhaseOutcome::Applied { final_gen } => {
                    persist_resource_generation_and_modified(
                        ctx.repo_real,
                        ctx.work_dir,
                        ctx.session.is_some(),
                        final_gen,
                        ctx.file_path,
                        is_deletion,
                    );
                    let capture = ctx.req.screenshot || !ctx.req.hook;
                    let (screenshot_path, visible_text) = if capture && !is_ios_device {
                        capture_screenshot_and_visible_text(
                            ctx.repo_real,
                            ctx.effective_udid,
                            ctx.effective_platform.eq_ignore_ascii_case("ios-simulator"),
                            ctx.effective_hot_port,
                            ctx.req.screenshot,
                        )
                    } else {
                        (None, Vec::new())
                    };
                    Ok(HotResourceReloadStep::respond(HotReloadResponse {
                        requires_full_rebuild: false,
                        ok: true,
                        ms: round_ms(ctx.started.elapsed()),
                        screenshot_path,
                        visible_text,
                        diagnostics: Vec::new(),
                        fallback_rebuilt: false,
                        skipped: false,
                        reason: None,
                        reloaded: Some(true),
                        rebound_swift: None,
                        rebound_objc: None,
                        rebound_symbols: None,
                        dylib_path: None,
                        module_name: None,
                        compiled_files: vec![ctx.file_path.to_path_buf()],
                        install_mode: None,
                    }))
                }
                DeliveryPhaseOutcome::RequiresFullRebuild { reason } => {
                    let diags = vec![CompilerDiagnostic {
                        severity: "error".into(),
                        file: Some(ctx.file_path.display().to_string()),
                        line: None,
                        column: None,
                        message: reason.clone(),
                        snippet: None,
                    }];
                    if ctx.allow_fallback && std::env::consts::OS == "macos" {
                        return Ok(HotResourceReloadStep::FallbackRebuild(diags));
                    }
                    Ok(resource_error_response(
                        ctx.req,
                        ctx.started,
                        true,
                        reason,
                        diags,
                        vec![ctx.file_path.to_path_buf()],
                    ))
                }
                DeliveryPhaseOutcome::Failed { err } => {
                    let msg = format!("{err:#}");
                    let diags = vec![CompilerDiagnostic {
                        severity: if ctx.req.hook {
                            "warning".into()
                        } else {
                            "error".into()
                        },
                        file: Some(ctx.file_path.display().to_string()),
                        line: None,
                        column: None,
                        message: msg.clone(),
                        snippet: None,
                    }];
                    if ctx.allow_fallback && std::env::consts::OS == "macos" {
                        return Ok(HotResourceReloadStep::FallbackRebuild(diags));
                    }
                    Ok(resource_error_response(
                        ctx.req,
                        ctx.started,
                        false,
                        msg,
                        diags,
                        vec![ctx.file_path.to_path_buf()],
                    ))
                }
            }
        }
        Err(err) => {
            let msg = format!("{err:#}");
            let diags = vec![CompilerDiagnostic {
                severity: "error".into(),
                file: Some(ctx.file_path.display().to_string()),
                line: None,
                column: None,
                message: msg.clone(),
                snippet: None,
            }];
            if ctx.allow_fallback && std::env::consts::OS == "macos" {
                return Ok(HotResourceReloadStep::FallbackRebuild(diags));
            }
            Ok(resource_error_response(
                ctx.req,
                ctx.started,
                false,
                msg,
                diags,
                Vec::new(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn cumulative_session_resource_changes_uses_disk_truth_for_recreated_and_deleted_files() {
        let td = tempfile::tempdir().unwrap();
        let recreated = td.path().join("Logo.png");
        std::fs::write(&recreated, b"png").unwrap();
        let deleted_now = td.path().join("Gone.strings");

        // Earlier in the session: `recreated` was marked deleted (`true`), and `deleted_now` was
        // marked modified (`false`). Disk state has since flipped for both.
        let mut session = BTreeMap::new();
        session.insert(recreated.clone(), true);
        session.insert(deleted_now.clone(), false);

        let cumulative = cumulative_session_resource_changes(&session, &[]);
        let by_path: BTreeMap<PathBuf, bool> = cumulative
            .into_iter()
            .map(|c| (c.path, c.is_deletion))
            .collect();
        assert_eq!(
            by_path.get(&recreated),
            Some(&false),
            "re-created file must be packaged as an update, not tombstoned"
        );
        assert_eq!(
            by_path.get(&deleted_now),
            Some(&true),
            "missing file must be tombstoned"
        );
    }

    #[test]
    fn verify_reset_resources_receipt_requires_both_ok_and_persisted_clear() {
        assert!(verify_reset_resources_receipt(&serde_json::json!({
            "ok": true,
            "persisted_clear": true
        }))
        .is_ok());
        assert!(verify_reset_resources_receipt(&serde_json::json!({
            "ok": true,
            "device_ack": { "ok": true, "persisted_clear": true }
        }))
        .is_ok());
        assert!(verify_reset_resources_receipt(&serde_json::json!({
            "ok": true,
            "persisted_clear": false
        }))
        .is_err());
        assert!(verify_reset_resources_receipt(&serde_json::json!({
            "ok": true
        }))
        .is_err());
        assert!(verify_reset_resources_receipt(&serde_json::json!({
            "ok": false,
            "persisted_clear": true
        }))
        .is_err());
    }

    struct MockRecoveryTransport {
        order: Arc<Mutex<Vec<&'static str>>>,
        reset_calls: Arc<Mutex<usize>>,
        push_result: Option<Result<StackFullPushResult<&'static str>>>,
    }

    impl ResourceStackRecoveryTransport for MockRecoveryTransport {
        type Applied = &'static str;

        async fn reset_resources(&mut self) -> Result<()> {
            *self.reset_calls.lock().unwrap() += 1;
            self.order.lock().unwrap().push("reset");
            Ok(())
        }

        async fn push_cumulative(
            &mut self,
            _wire_bundle_bytes: &[u8],
        ) -> Result<StackFullPushResult<&'static str>> {
            self.order.lock().unwrap().push("push");
            self.push_result
                .take()
                .expect("unexpected push_cumulative call")
        }
    }

    #[tokio::test]
    async fn stack_full_recovery_skips_reset_when_session_untracked_or_empty() {
        let td = tempfile::tempdir().unwrap();
        let f = td.path().join("Localizable.strings");
        std::fs::write(&f, "\"a\" = \"b\";\n").unwrap();
        let current = vec![DirectResourceChangeFile {
            path: f.clone(),
            is_deletion: false,
            previous_xcstrings_json: None,
        }];

        let mut session = BTreeMap::new();
        session.insert(f.clone(), false);
        let reset_calls = Arc::new(Mutex::new(0usize));
        let mut tr = MockRecoveryTransport {
            order: Arc::new(Mutex::new(Vec::new())),
            reset_calls: reset_calls.clone(),
            push_result: None,
        };
        let out = recover_from_resource_stack_full(&mut tr, false, &session, &current, |_| async {
            unreachable!("must not build when session_tracked=false")
        })
        .await;
        assert_eq!(*reset_calls.lock().unwrap(), 0);
        assert!(matches!(
            out,
            StackFullRecoveryOutcome::EscalateFullRebuild {
                reset_sent: false,
                ..
            }
        ));

        let empty_session = BTreeMap::new();
        let out2 =
            recover_from_resource_stack_full(&mut tr, true, &empty_session, &current, |_| async {
                unreachable!("must not build when prior session history is empty")
            })
            .await;
        assert_eq!(*reset_calls.lock().unwrap(), 0);
        assert!(matches!(
            out2,
            StackFullRecoveryOutcome::EscalateFullRebuild {
                reset_sent: false,
                ..
            }
        ));
    }

    fn dummy_patch_ready(wire_bundle_bytes: Vec<u8>) -> DirectResourceHotOutcome {
        DirectResourceHotOutcome::PatchReady {
            output: Box::new(xcloom_pack::resource_patch::ResourcePatchBuildOutput {
                patch_dir: PathBuf::new(),
                manifest_path: PathBuf::new(),
                manifest: xcloom_pack::resource_patch::ResourcePatchManifest {
                    schema_version: xcloom_pack::resource_patch::RESOURCE_PATCH_SCHEMA_VERSION,
                    generation: 2,
                    baseline_code_uuid: xcloom_pack::resource_patch::GOLDEN_BASELINE_CODE_UUID
                        .to_string(),
                    updated: Vec::new(),
                    deleted: Vec::new(),
                    patch_car_rel_path: None,
                    bundle_patch_car_rel_paths: BTreeMap::new(),
                    lproj_rel_paths: Vec::new(),
                    bundle_info_plist_rel_paths: Vec::new(),
                    file_sha256: BTreeMap::new(),
                    file_sizes: BTreeMap::new(),
                },
            }),
            wire_bundle_bytes,
            updated_count: 2,
            deleted_count: 0,
        }
    }

    #[tokio::test]
    async fn stack_full_recovery_builds_before_reset_and_escalates_on_post_reset_failure() {
        let td = tempfile::tempdir().unwrap();
        let f1 = td.path().join("a.strings");
        let f2 = td.path().join("b.strings");
        std::fs::write(&f1, "\"a\" = \"1\";\n").unwrap();
        std::fs::write(&f2, "\"b\" = \"2\";\n").unwrap();
        let mut session = BTreeMap::new();
        session.insert(f1.clone(), false);
        let current = vec![DirectResourceChangeFile {
            path: f2.clone(),
            is_deletion: false,
            previous_xcstrings_json: None,
        }];

        // 1. Pre-reset build failure MUST NOT touch the device (`reset` never called).
        let reset_calls = Arc::new(Mutex::new(0usize));
        let mut tr1 = MockRecoveryTransport {
            order: Arc::new(Mutex::new(Vec::new())),
            reset_calls: reset_calls.clone(),
            push_result: None,
        };
        let build_fail =
            recover_from_resource_stack_full(&mut tr1, true, &session, &current, |_| async {
                anyhow::bail!("actool boom")
            })
            .await;
        assert_eq!(*reset_calls.lock().unwrap(), 0);
        assert!(matches!(
            build_fail,
            StackFullRecoveryOutcome::EscalateFullRebuild {
                reset_sent: false,
                ..
            }
        ));

        // 2. Post-reset push failure MUST escalate directly to full rebuild (`reset_sent: true`).
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let o1 = order.clone();
        let mut tr2 = MockRecoveryTransport {
            order: order.clone(),
            reset_calls: Arc::new(Mutex::new(0)),
            push_result: Some(Err(anyhow::anyhow!("connection reset after clear"))),
        };
        let post_reset_fail = recover_from_resource_stack_full(
            &mut tr2,
            true,
            &session,
            &current,
            |cum| async move {
                assert_eq!(
                    cum.len(),
                    2,
                    "cumulative must include both session and current files"
                );
                o1.lock().unwrap().push("build");
                Ok(dummy_patch_ready(b"XCLRP1\0\0cum".to_vec()))
            },
        )
        .await;
        assert_eq!(*order.lock().unwrap(), vec!["build", "reset", "push"]);
        assert!(matches!(
            post_reset_fail,
            StackFullRecoveryOutcome::EscalateFullRebuild {
                reset_sent: true,
                ..
            }
        ));

        // 3. Happy path: strict build -> reset -> push order returns `Recovered`.
        let happy_order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let h1 = happy_order.clone();
        let mut tr3 = MockRecoveryTransport {
            order: happy_order.clone(),
            reset_calls: Arc::new(Mutex::new(0)),
            push_result: Some(Ok(StackFullPushResult::Applied("applied"))),
        };
        let ok =
            recover_from_resource_stack_full(&mut tr3, true, &session, &current, |_| async move {
                h1.lock().unwrap().push("build");
                Ok(dummy_patch_ready(b"XCLRP1\0\0ok".to_vec()))
            })
            .await;
        assert_eq!(*happy_order.lock().unwrap(), vec!["build", "reset", "push"]);
        assert!(matches!(
            ok,
            StackFullRecoveryOutcome::Recovered {
                applied: "applied",
                updated_count: 2,
                deleted_count: 0,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn stack_full_recovery_marks_reset_sent_even_when_reset_call_times_out_and_preserves_cumulative_repush(
    ) {
        struct FailingResetTransport;
        impl ResourceStackRecoveryTransport for FailingResetTransport {
            type Applied = ();
            async fn reset_resources(&mut self) -> Result<()> {
                anyhow::bail!("reset ack timed out after transmit")
            }
            async fn push_cumulative(&mut self, _: &[u8]) -> Result<StackFullPushResult<()>> {
                unreachable!("must not push when reset returned error")
            }
        }

        let td = tempfile::tempdir().unwrap();
        let f1 = td.path().join("a.strings");
        let f2 = td.path().join("b.strings");
        std::fs::write(&f1, "\"a\" = \"1\";\n").unwrap();
        std::fs::write(&f2, "\"b\" = \"2\";\n").unwrap();
        let mut session_map = BTreeMap::new();
        session_map.insert(f1.clone(), false);
        let current = vec![DirectResourceChangeFile {
            path: f2.clone(),
            is_deletion: false,
            previous_xcstrings_json: None,
        }];
        let mut tr = FailingResetTransport;
        let out =
            recover_from_resource_stack_full(&mut tr, true, &session_map, &current, |_| async {
                Ok(dummy_patch_ready(b"XCLRP1\0\0cum".to_vec()))
            })
            .await;
        assert!(
            matches!(
                out,
                StackFullRecoveryOutcome::EscalateFullRebuild {
                    reset_sent: true,
                    ..
                }
            ),
            "attempted reset timeout MUST set reset_sent=true so callers force cumulative repush"
        );

        // Verify `DevResourceWatchState` persists `needs_cumulative_repush` across failed rebuild
        // and merges session edits so the next attempt includes BOTH `f1` and `f2` (never `f2` alone).
        let mut watch = crate::devux::DevResourceWatchState::new(BTreeMap::new());
        watch.session_modified_resources.insert(f1.clone(), false);
        watch.mark_needs_cumulative_repush(&current);
        assert!(watch.needs_cumulative_repush);
        let cum = cumulative_session_resource_changes(&watch.session_modified_resources, &current);
        assert_eq!(
            cum.len(),
            2,
            "cumulative repush must keep earlier f1 plus f2"
        );

        // Verify concurrent locked updates to `.xcloom/hot-session.json` never clobber keys.
        let repo = td.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        crate::hot_reload_cli::save_hot_session_state(&repo, &HotSessionState::default());
        let mut handles = Vec::new();
        for idx in 0..8usize {
            let repo_c = repo.clone();
            let p = td.path().join(format!("f_{idx}.strings"));
            handles.push(std::thread::spawn(move || {
                update_hot_session_state_locked(&repo_c, |s| {
                    s.session_modified_resources.insert(p, false);
                    s.needs_cumulative_repush = true;
                });
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let loaded = crate::hot_reload_cli::load_hot_session_state(&repo).unwrap();
        assert!(loaded.needs_cumulative_repush);
        assert_eq!(
            loaded.session_modified_resources.len(),
            8,
            "LockedFile read-modify-write must preserve all 8 concurrent updates"
        );
    }

    #[test]
    fn both_swift_agents_reset_reply_contracts_pass_verify_reset_resources_receipt() {
        // Verify BOTH embedded Swift agents (`libXCLoomHotAgent.dylib` loopback &
        // `libXCLoomHotKernel.dylib` device kernel) emit `persisted_clear: true` in their reset
        // reply and respect standalone sweep / clear-before-reset ordering.
        let canvas_src = xcloom_canvas::hot_reload::XCLOOM_HOT_AGENT_SWIFT;
        let reset_idx = canvas_src
            .find("if doReset {")
            .expect("canvas agent must handle doReset");
        let canvas_reset_block = &canvas_src[reset_idx..reset_idx + 520];
        assert!(
            canvas_reset_block.contains("sweepStandaloneLayers: true"),
            "canvas agent reset must sweep standalone layers: {canvas_reset_block}"
        );
        assert!(
            canvas_reset_block.contains("\"persisted_clear\": true"),
            "canvas agent reset must emit persisted_clear: true: {canvas_reset_block}"
        );

        let kernel_src = xcloom_sim::device_agent_sources::XCLOOM_HOT_KERNEL_SWIFT;
        let k_idx = kernel_src
            .find("if (json[\"reset\"] as? Bool) == true {")
            .expect("hot kernel must handle reset");
        let kernel_reset_block = &kernel_src[k_idx..k_idx + 850];
        let clear_pos = kernel_reset_block
            .find("store.clearResourceOverlay")
            .expect("kernel reset must clear A2 store");
        let reset_pos = kernel_reset_block
            .find("resetToBaseline(triggerRedraw: true)")
            .expect("kernel reset must reset router");
        assert!(
            clear_pos < reset_pos,
            "kernel must clear persisted A2 overlay BEFORE wiping in-memory router state"
        );
        assert!(
            kernel_reset_block.contains("\"error_kind\": \"storage_error\""),
            "kernel reset failure must report error_kind=storage_error"
        );
        assert!(
            kernel_reset_block.contains("\"persisted_clear\": true"),
            "kernel reset success must emit persisted_clear: true"
        );

        // Both agents' actual serialized reset JSON replies must pass `verify_reset_resources_receipt`.
        let canvas_reply = serde_json::json!({
            "ok": true,
            "reset": true,
            "persisted_clear": true,
            "generation": 0,
            "pid": 1234
        });
        let kernel_reply = serde_json::json!({
            "ok": true,
            "reset": true,
            "generation": 0,
            "persisted_clear": true,
            "pid": 1234
        });
        let kernel_fail_reply = serde_json::json!({
            "ok": false,
            "reset": false,
            "persisted_clear": false,
            "error_kind": "storage_error",
            "error": "failed to clear persisted resource overlay in A2 generation store",
            "pid": 1234
        });
        assert!(verify_reset_resources_receipt(&canvas_reply).is_ok());
        assert!(verify_reset_resources_receipt(&kernel_reply).is_ok());
        assert!(verify_reset_resources_receipt(&kernel_fail_reply).is_err());
    }
}
