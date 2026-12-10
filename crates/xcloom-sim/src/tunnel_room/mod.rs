//! Canonical tunnel room lifecycle, state persistence, pairing handout & approval, R-5 rotation,
//! cross-restart room reuse, shared `d2h` inbox, and blocking wait engine.

pub mod artifact_events;
pub mod inbox;
pub(crate) mod lock;
pub mod pairing;
pub mod relay_auth;
pub mod reuse;
pub mod rotation;
pub mod state;
pub mod wait;

pub use crate::tunnel_client::generate_recoverable_host_keypair;
pub(crate) use inbox::{
    flush_buffered_d2h_to_shared_inbox_locked, wait_for_shared_inbox_device_ack,
};
pub use inbox::{sync_attached_tunnel_room_state_at, sync_room_tx_state_at, ArtifactIngestHook};
pub(crate) use lock::RoomStateFileLock;
pub(crate) use pairing::{approve_device_with_registry, normalize_fingerprint};
pub use pairing::{
    approve_room_device, execute_tunnel_devices, persistent_scalar_for_host_pubkey,
    public_device_env, resolve_host_keypair, write_pairing_handout, PairingHandout,
    ResolvedHostKey, SECRET_ENV_KEYS,
};
pub(crate) use state::{env_trim, write_private_json_atomic_fsync};
pub use state::{
    forget_stopped_local_room, host_keypair_from_hex, load_attachable_tunnel_room,
    load_attachable_tunnel_room_from_paths, load_saved_tunnel_room_from_paths, opt_trim,
    persist_tunnel_room_state, sanitize_room_file_stem, save_host_created_tunnel_room,
    save_host_created_tunnel_room_as_active_at, save_host_created_tunnel_room_at,
    saved_room_device_relay_url, AttachableTunnelRoom, LocalRoomCleanupGuard, NewTunnelRoom,
    SavedTunnelRoomState, TunnelApproveOptions, TunnelPushOptions, TunnelStartOptions,
    TunnelStatePaths, TunnelStatusOptions, TunnelStopOptions,
};

use crate::tunnel_client::{
    ensure_ack_matches_payload_kind, looks_like_macho_image, looks_like_resource_patch_bundle,
};
use crate::{EdgeTunnelPairPayload, TunnelDeviceAck, TunnelPayloadKind};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};
use xcloom_core::edge_tunnel::{
    compress_tunnel_payload, fingerprints_match, normalize_relay_base_url, relay_url_is_loopback,
    tunnel_key_fingerprint, CloudflaredTunnelHandle, EdgePollResponse, ReplayWindow,
    TrustedDeviceLookup, TrustedDeviceRegistry, TunnelKeyPair, TunnelRole, ROOM_TOKEN_HEADER,
};
use xcloom_core::http_client::{no_redirect_client, read_error_text_capped, read_json_capped};

/// Largest relay poll / health response body the host reads (matches the device's poll cap).
pub const MAX_RELAY_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Largest part of a relay error body kept for the error message.
pub const MAX_RELAY_ERROR_BODY_BYTES: usize = 16 * 1024;
/// How often a running `cloudflared` child is checked while a session depends on it.
pub(crate) const CLOUDFLARED_LIVENESS_INTERVAL: Duration = Duration::from_secs(2);
/// Maximum hot-patch `.dylib` size loaded by `push-dylib` (256 MiB).
const MAX_PUSH_DYLIB_BYTES: u64 = 256 * 1024 * 1024;

/// Read a user-supplied `.dylib` file (following a convenience symlink such as `latest.dylib` to
/// a regular file, while refusing directories/FIFOs/devices without blocking and capping size at
/// `max_bytes`).
fn read_bounded_dylib_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = open_opts
        .open(path)
        .with_context(|| format!("opening .dylib '{}'", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("stat .dylib '{}'", path.display()))?;
    if !meta.is_file() {
        bail!("refusing non-regular .dylib path '{}'", path.display());
    }
    if meta.len() > max_bytes {
        bail!(
            ".dylib '{}' exceeds maximum allowed size ({} > {max_bytes} bytes)",
            path.display(),
            meta.len()
        );
    }
    let cap = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("reading .dylib '{}'", path.display()))?;
    if buf.len() as u64 > max_bytes {
        bail!(
            ".dylib '{}' exceeds maximum allowed size ({} > {max_bytes} bytes)",
            path.display(),
            buf.len()
        );
    }
    Ok(buf)
}

/// Resolve when the process is asked to stop: Ctrl-C (SIGINT), SIGTERM, or SIGHUP. Long-running
/// tunnel commands await this so that `Drop` reaps the local hub and the `cloudflared` child on
/// every ordinary termination path, not only on Ctrl-C.
pub async fn wait_for_shutdown_signal() {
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
pub async fn wait_for_cloudflared_exit(cf: &mut Option<CloudflaredTunnelHandle>) -> String {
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
pub fn ensure_device_reachable_relay(relay_url: &str, context: &str) -> Result<()> {
    if relay_url_is_loopback(relay_url) {
        bail!(
            "XCLOOM-TUNNEL-LOOPBACK-RELAY: {context} targets a physical device, but the relay URL {relay_url} is this Mac's loopback address, which the device cannot reach. Use `--cloudflare` (a user-space cloudflared quick tunnel) or `--relay-url https://<relay>`"
        );
    }
    Ok(())
}

/// Rooms created by `xcloom dev --device tunnel` approve their first device: the pair secret of
/// such a room only reaches the app through this host's launch environment or terminal, never
/// through the relay. A different device paired later is still refused.
pub fn trust_first_dev_device(_room: &str, _fingerprint: &str) -> Option<bool> {
    Some(true)
}

pub(crate) fn tunnel_start_report(
    saved: &SavedTunnelRoomState,
    pair: &EdgeTunnelPairPayload,
    handout: &PairingHandout,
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

/// Running local edge relay hub + optional `cloudflared` quick tunnel handle.
pub struct LocalTunnelHubHandle {
    pub local_port: u16,
    pub stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    pub srv_task: tokio::task::JoinHandle<()>,
    pub cloudflared: Option<CloudflaredTunnelHandle>,
}

/// Started tunnel room (external relay or process-local hub), persisted state, and pairing handout.
pub struct StartedTunnelRoom {
    pub room_id: String,
    pub device_url: String,
    pub pair: EdgeTunnelPairPayload,
    pub handout: PairingHandout,
    pub report: Value,
    pub local_hub: Option<LocalTunnelHubHandle>,
}

/// Start a tunnel room on an external `--relay-url` or a fresh local `/v1/edge` hub (optionally
/// published via `cloudflared`), persist its state under `paths`, and write the private pairing
/// handout files.
pub async fn start_tunnel_room(
    opts: &TunnelStartOptions,
    paths: &TunnelStatePaths,
    create_token_override: Option<&str>,
) -> Result<StartedTunnelRoom> {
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

    let (device_url, host_url) = if let Some(explicit) = external_relay {
        let u = normalize_relay_base_url(&explicit)?;
        if create_token.is_none() {
            create_token = relay_auth::resolve_relay_edge_create_token(None, &u);
        }
        (u.clone(), u)
    } else {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", opts.port))
            .await
            .with_context(|| format!("binding local edge relay on 127.0.0.1:{}", opts.port))?;
        let lport = listener.local_addr()?.port();
        local_port_opt = Some(lport);
        let (router, local_create_token) = xcloom_edge_relay::build_local_edge_relay_router();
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
    let mut creator = crate::EdgeTunnelHostClient::new()?
        .with_persistent_host_scalar(resolved_host.persistent_scalar());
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
    let report = tunnel_start_report(
        &saved,
        &pair,
        &handout,
        local_port_opt,
        opts.once,
        resolved_host.is_persistent,
    );
    let local_hub = local_srv_task.map(|srv_task| LocalTunnelHubHandle {
        local_port: local_port_opt.unwrap_or(0),
        stop_tx: local_srv_stop_tx,
        srv_task,
        cloudflared: cf_guard,
    });
    Ok(StartedTunnelRoom {
        room_id,
        device_url,
        pair,
        handout,
        report,
        local_hub,
    })
}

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
        return wait::wait_for_tunnel_status_with_shutdown(
            opts,
            || execute_tunnel_status_once(opts, paths, true),
            wait_for_shutdown_signal(),
        )
        .await;
    }
    execute_tunnel_status_once(opts, paths, false).await
}

pub(crate) async fn execute_tunnel_status_once(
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

    let http = no_redirect_client(Duration::from_secs(15))?;
    let health_resp = http
        .get(format!("{relay_url}/v1/edge/health"))
        .send()
        .await
        .map_err(|e| {
            wait::RelayRequestFailed::no_answer(format!("GET {relay_url}/v1/edge/health"), e)
        })?;
    if !health_resp.status().is_success() {
        let st = health_resp.status();
        return Err(wait::RelayRequestFailed::err(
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
                wait::RelayRequestFailed::no_answer(format!("polling room {rid} on {host_url}"), e)
            })?;
        if !poll_resp.status().is_success() {
            let st = poll_resp.status();
            let txt = read_error_text_capped(poll_resp, MAX_RELAY_ERROR_BODY_BYTES).await;
            let msg = format!("room status poll failed (HTTP {st}): {}", txt.trim());
            return Err(wait::RelayRequestFailed::err(Some(st.as_u16()), msg));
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
            .is_some_and(|a| fingerprints_match(a, fp)),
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

/// Merge a device receipt (or its absence under `--no-wait-ack`) into a push-dylib JSON result.
fn attach_receipt_fields(v: &mut Value, ack: Option<&TunnelDeviceAck>) {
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
            if let Some(pc) = a.persisted_clear {
                obj.insert("persisted_clear".into(), json!(pc));
            }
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

/// Push a hot-patch dylib to the device paired with a room created on this host with explicit
/// receipt timeout, confirmation hook, and optional artifact-ingest hook.
pub async fn push_dylib_with(
    opts: &TunnelPushOptions,
    paths: &TunnelStatePaths,
    ack_timeout: Option<Duration>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Result<Value> {
    let dylib_path = &opts.dylib_path;
    if dylib_path.as_os_str().is_empty() {
        bail!("tunnel push-dylib requires a `.dylib` path (`--dylib <path>`; MCP `dylib_path`)");
    }
    let raw_bytes = read_bounded_dylib_bytes(dylib_path, MAX_PUSH_DYLIB_BYTES)?;
    if !opts.dry_run && !looks_like_macho_image(&raw_bytes) {
        bail!(
            "{} is not a Mach-O dylib ({} bytes); refusing to push it as a hot patch",
            dylib_path.display(),
            raw_bytes.len()
        );
    }
    if opts.dry_run {
        return dry_run_push(opts, &raw_bytes);
    }
    push_payload_to_saved_room(
        TunnelPayloadKind::HotDylib,
        &raw_bytes,
        opts,
        paths,
        ack_timeout,
        confirm,
        on_artifacts,
    )
    .await
    .map_err(|err| rotation::on_room_gone(paths, err))
}

/// Push an incremental C-1 resource patch (`XCLRP1`) wire bundle to the device paired with a room
/// created on this host with explicit receipt timeout, confirmation hook, and optional
/// artifact-ingest hook.
pub async fn push_resource_patch_with(
    wire_bundle: &[u8],
    opts: &TunnelPushOptions,
    paths: &TunnelStatePaths,
    ack_timeout: Option<Duration>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Result<Value> {
    if !looks_like_resource_patch_bundle(wire_bundle) {
        bail!(
            "resource patch payload ({} bytes) is missing the `XCLRP1` wire magic header",
            wire_bundle.len()
        );
    }
    push_payload_to_saved_room(
        TunnelPayloadKind::ResourcePatch,
        wire_bundle,
        opts,
        paths,
        ack_timeout,
        confirm,
        on_artifacts,
    )
    .await
    .map_err(|err| rotation::on_room_gone(paths, err))
}

/// Send `{"cmd":"reload_resources","reset":true}` over E2EE tunnel to clear the device's
/// resource overlay stack before pushing a cumulative recovery bundle on `resource_stack_full`.
pub async fn reset_resources_over_tunnel_with(
    opts: &TunnelPushOptions,
    paths: &TunnelStatePaths,
    ack_timeout: Option<Duration>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Result<Value> {
    let out = push_payload_to_saved_room(
        TunnelPayloadKind::ControlJson,
        br#"{"cmd":"reload_resources","reset":true}"#,
        opts,
        paths,
        ack_timeout,
        confirm,
        on_artifacts,
    )
    .await
    .map_err(|err| rotation::on_room_gone(paths, err))?;
    if ack_timeout.is_some() {
        let ack_ok = out["device_ack"]["ok"].as_bool() == Some(true);
        let persisted_clear = out["device_ack"]["persisted_clear"]
            .as_bool()
            .or_else(|| out["persisted_clear"].as_bool())
            == Some(true);
        if !ack_ok || !persisted_clear {
            bail!(
                "device did not confirm persisted resource overlay reset (ok={ack_ok}, persisted_clear={persisted_clear}): {out}"
            );
        }
    }
    Ok(out)
}

async fn push_payload_to_saved_room(
    kind: TunnelPayloadKind,
    raw_bytes: &[u8],
    opts: &TunnelPushOptions,
    paths: &TunnelStatePaths,
    ack_timeout: Option<Duration>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
    on_artifacts: Option<ArtifactIngestHook<'_>>,
) -> Result<Value> {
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
    let mut room_lock = RoomStateFileLock::for_room(&paths.rooms_dir, &rid).await?;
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
    let rotated =
        rotation::rotate_room_if_due_locked(&room_lock, paths, &rid, &mut client, on_artifacts)
            .await?;
    if let Some(rotated) = rotated {
        drop(room_lock);
        rid = rotated.pair_payload.room_id.clone();
        room_lock = RoomStateFileLock::for_room(&paths.rooms_dir, &rid).await?;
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
        flush_buffered_d2h_to_shared_inbox_locked(&room_lock, &paths.rooms_dir, &rid, &mut client)?;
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
    drop(room_lock);
    if let Some(ingest) = on_artifacts
        && !flushed_artifacts.is_empty()
    {
        ingest(
            &paths.rooms_dir,
            &paths.active_file,
            &rid,
            flushed_artifacts,
        );
    }
    if let Some(sess) = client.session_mut() {
        sess.set_tx_payload_generation(Some(generation));
    }

    let metrics = client.push_payload_bytes(kind, raw_bytes).await?;
    let _ = sync_room_tx_state_at(
        &paths.rooms_dir,
        &paths.active_file,
        &rid,
        &mut client,
        false,
        false,
        on_artifacts,
    )
    .await;

    let ack = match ack_timeout {
        Some(timeout) => {
            let waited = wait_for_shared_inbox_device_ack(
                paths,
                &rid,
                &mut client,
                metrics.seq,
                timeout,
                on_artifacts,
            )
            .await
            .and_then(|a| {
                ensure_ack_matches_payload_kind(kind, metrics.seq, &a)?;
                Ok(a)
            });
            let kind_label = match kind {
                TunnelPayloadKind::HotDylib => "hot patch",
                TunnelPayloadKind::ResourcePatch => "resource patch",
                TunnelPayloadKind::ControlJson => "control command",
                TunnelPayloadKind::RawBytes => "payload",
            };
            Some(waited.with_context(|| {
                format!("{kind_label} was delivered to room {rid} but the device did not confirm loading it")
            })?)
        }
        None => None,
    };

    let mut out = json!({
        "ok": true,
        "dry_run": false,
        "generation": generation,
        "dylib_path": &opts.dylib_path,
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
        && !fingerprints_match(prev, &fp)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_bounded_dylib_bytes_follows_regular_symlink_rejects_dir_and_fifo_and_enforces_cap() {
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("patch.dylib");
        std::fs::write(&regular, b"macho").unwrap();

        assert_eq!(read_bounded_dylib_bytes(&regular, 16).unwrap(), b"macho");

        let cap_err = read_bounded_dylib_bytes(&regular, 4).unwrap_err();
        assert!(
            cap_err.to_string().contains("exceeds maximum allowed size"),
            "unexpected cap error: {cap_err:#}"
        );

        let dir_err = read_bounded_dylib_bytes(dir.path(), 16).unwrap_err();
        assert!(
            dir_err.to_string().contains("non-regular"),
            "unexpected dir error: {dir_err:#}"
        );

        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;

            let symlink = dir.path().join("latest.dylib");
            std::os::unix::fs::symlink(&regular, &symlink).unwrap();
            assert_eq!(read_bounded_dylib_bytes(&symlink, 16).unwrap(), b"macho");

            let fifo = dir.path().join("pipe.dylib");
            let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
            let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
            assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

            // Must return immediately (O_NONBLOCK) and reject the non-regular FIFO.
            let fifo_err = read_bounded_dylib_bytes(&fifo, 16).unwrap_err();
            assert!(
                fifo_err.to_string().contains("non-regular"),
                "unexpected fifo error: {fifo_err:#}"
            );
        }
    }
}
