//! Tunnel room preparation, hot-patch delivery over E2EE relay tunnels, and stored-property
//! layout rebuild reporting for `xcloom dev`.

use super::DevOptions;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::path::Path;
use std::time::Duration;
use xcloom_core::edge_tunnel::{normalize_relay_base_url, CloudflaredTunnelHandle};
use xcloom_edge_relay::spawn_local_edge_relay;
use xcloom_sim::{EdgeTunnelHostClient, EdgeTunnelPairPayload, TunnelPayloadKind};

/// Host side of `xcloom dev --device tunnel`: the room is created (or re-attached) BEFORE the app
/// is installed and launched, so its pairing configuration can be handed to the app at launch.
pub(crate) struct DevTunnel {
    pub client: EdgeTunnelHostClient,
    pub pair: EdgeTunnelPairPayload,
    pub room_id: String,
    local_relay_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for DevTunnel {
    fn drop(&mut self) {
        if let Some(t) = self.local_relay_task.take() {
            t.abort();
        }
    }
}

/// Production entry point: `xcloom dev --device tunnel` always targets a physical device, which
/// resolves loopback relay URLs to itself. New rooms are checked before anything is spawned;
/// re-attached rooms are checked against the URL the device would be given.
pub(crate) async fn prepare_dev_tunnel(args: &DevOptions) -> Result<DevTunnel> {
    const WHAT: &str = "`xcloom dev --device tunnel`";
    let reattach = args
        .room_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if !reattach {
        match args
            .relay_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(u) => crate::edge_cli::ensure_device_reachable_relay(u, WHAT)?,
            None if !args.cloudflare => {
                crate::edge_cli::ensure_device_reachable_relay("http://127.0.0.1", WHAT)?
            }
            None => {}
        }
    }
    let tunnel = prepare_dev_tunnel_at(args, None).await?;
    crate::edge_cli::ensure_device_reachable_relay(&tunnel.pair.relay_url, WHAT)?;
    Ok(tunnel)
}

/// `state_paths = Some((rooms_dir, active_file))` overrides the host's tunnel room cache (tests).
/// Any device reach is accepted here: tests drive same-host devices through loopback relays.
pub(crate) async fn prepare_dev_tunnel_at(
    args: &DevOptions,
    state_paths: Option<(&Path, &Path)>,
) -> Result<DevTunnel> {
    let ack_timeout =
        (!args.no_wait_ack).then(|| Duration::from_secs(args.ack_timeout_secs.max(1)));
    let explicit_relay = args
        .relay_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_relay_base_url)
        .transpose()?;

    // Re-attach to a room created earlier on this host (`xcloom tunnel start`, or a previous `dev`).
    if let Some(rid) = args
        .room_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let room = match state_paths {
            Some((rooms, active)) => {
                crate::edge_cli::load_attachable_tunnel_room_from_paths(rooms, active, rid)?
            }
            None => crate::edge_cli::load_attachable_tunnel_room(rid)?,
        };
        if let Some(ref given) = args.pair_secret
            && given.trim() != room.pair_secret
        {
            bail!("--pair-secret does not match the secret room '{rid}' was created with");
        }
        let (device_relay, host_relay) = match explicit_relay {
            Some(u) => (u.clone(), u),
            None => (room.relay_url.clone(), room.host_relay_url.clone()),
        };
        let token = args
            .room_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| room.room_token.clone());
        let mut client = crate::tunnel_cli::rotation::saved_room_client(
            &device_relay,
            room.create_room_token.as_deref(),
        )?
        .with_ack_timeout(ack_timeout)
        .with_restored_state(&room.session_state)?;
        client.attach_existing_room(
            &host_relay,
            &room.room_id,
            &token,
            room.host_kp.clone(),
            Some(&room.pair_secret),
        )?;
        let pair = EdgeTunnelPairPayload::new(
            &device_relay,
            &room.room_id,
            &token,
            &room.host_kp.public_key_x963_b64(),
            &room.pair_secret,
        );
        return Ok(DevTunnel {
            client,
            pair,
            room_id: room.room_id,
            local_relay_task: None,
        });
    }
    if args
        .room_token
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        bail!(
            "--room-token requires --room-id (the host key of the room must be known on this host)"
        );
    }
    let mut client = EdgeTunnelHostClient::new()?.with_ack_timeout(ack_timeout);
    let mut local_relay_task = None;
    let mut local_create_token: Option<String> = None;
    // `device_relay` goes to the app; `host_relay` is what this host talks to. Behind cloudflared
    // the host stays on loopback instead of looping out through the public URL.
    let (device_relay, host_relay) = if let Some(url) = explicit_relay {
        if let Some(tok) =
            crate::preview_cli::relay_auth::resolve_relay_edge_create_token(None, &url)
        {
            client = client.with_create_room_token(Some(tok));
        }
        (url.clone(), url)
    } else {
        let (lport, create_token, rtask) = spawn_local_edge_relay().await?;
        local_relay_task = Some(rtask);
        local_create_token = Some(create_token.clone());
        client = client.with_create_room_token(Some(create_token));
        let loopback = format!("http://127.0.0.1:{lport}");
        if args.cloudflare {
            let cf = tokio::task::spawn_blocking(move || {
                CloudflaredTunnelHandle::spawn(lport, Duration::from_secs(20))
            })
            .await
            .context("joining cloudflared spawn task")??;
            let pub_u = cf.public_url.trim_end_matches('/').to_string();
            client = client.with_cloudflared(cf);
            (pub_u, loopback)
        } else {
            (loopback.clone(), loopback)
        }
    };
    // Rotation happens only before a push reserves its sequence (`rotate_room_if_due`), and a new
    // room is handed to the device on its own relay URL.
    client = client
        .with_auto_rotate(false)
        .with_device_relay_url(Some(device_relay.clone()));
    let (scalar, host_kp) = crate::edge_cli::generate_recoverable_host_keypair();
    let host_pub = host_kp.public_key_x963_b64();
    let (room_id, room_token, _, created) = client
        .create_room_with_keypair(&host_relay, args.pair_secret.as_deref(), host_kp)
        .await?;
    let secret = created
        .pair_secret
        .clone()
        .ok_or_else(|| anyhow::anyhow!("host client returned no pair secret"))?;
    let pair = EdgeTunnelPairPayload::new(&device_relay, &room_id, &room_token, &host_pub, &secret);
    let new_room = crate::edge_cli::NewTunnelRoom {
        relay_url: &device_relay,
        host_relay_url: Some(&host_relay),
        room_id: &room_id,
        room_token: &room_token,
        host_scalar: &scalar,
        pair_secret: &secret,
        local_hub: local_relay_task.is_some(),
        create_room_token: local_create_token.as_deref(),
    };
    match state_paths {
        Some((rooms, _)) => crate::edge_cli::save_host_created_tunnel_room_at(rooms, &new_room)?,
        None => crate::edge_cli::save_host_created_tunnel_room(&new_room)?,
    }
    Ok(DevTunnel {
        client,
        pair,
        room_id,
        local_relay_task,
    })
}

/// `--json` event announcing the room. The room token and pair secret stay out of it: the
/// pairing link, its QR code and the full launch environment go to private `0600` files next to
/// the room state (as for `xcloom tunnel start`), and the event names those files.
pub(crate) fn tunnel_room_ready_event(
    tunnel: &DevTunnel,
    rooms_dir: &Path,
    wait_ack: bool,
) -> Result<serde_json::Value> {
    let safe: String = tunnel
        .room_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if safe.is_empty() {
        bail!("invalid room id '{}'", tunnel.room_id);
    }
    let handout =
        crate::tunnel_cli::pairing::write_pairing_handout(rooms_dir, &safe, &tunnel.pair)?;
    Ok(serde_json::json!({
        "event": "tunnel_room_ready",
        "room_id": tunnel.room_id,
        "relay_url": tunnel.pair.relay_url,
        "host_fingerprint": xcloom_core::edge_tunnel::tunnel_key_fingerprint(&tunnel.pair.host_pubkey_x963_b64).ok(),
        "pair_link_file": handout.pair_link_file,
        "pair_qr_svg_file": handout.pair_qr_svg_file,
        "device_env_file": handout.device_env_file,
        "device_env": crate::tunnel_cli::pairing::public_device_env(&tunnel.pair),
        "secret_env_keys": crate::tunnel_cli::pairing::SECRET_ENV_KEYS,
        "wait_ack": wait_ack,
    }))
}

/// Result of one hot patch pushed through the tunnel.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DevTunnelPushOutcome {
    /// `Some(true)` once the device confirmed `dlopen`; `None` when the receipt was not awaited.
    pub reloaded: Option<bool>,
    pub rebound_swift: usize,
    pub rebound_objc: usize,
    pub loaded_path: Option<String>,
    pub push_ms: f64,
    /// Patch generation sealed into the payload metadata.
    pub generation: Option<u64>,
    /// Reported by `reload_resources` `{"reset":true}` replies when A2 persisted clear succeeded.
    pub persisted_clear: Option<bool>,
}

/// Push a signed patch to the paired device and return what the device reported. Sequence numbers
/// and the patch generation are reserved in the room's saved state first, so other host processes
/// using the same room can never reuse a nonce. Errors (not paired, cloudflared gone, a different
/// device, no receipt, device-side load failure) are returned.
pub(crate) async fn push_dev_patch_over_tunnel(
    tunnel: &mut DevTunnel,
    dylib: &[u8],
    pair_wait: Duration,
) -> Result<DevTunnelPushOutcome> {
    push_dev_patch_over_tunnel_at(tunnel, dylib, pair_wait, None).await
}

pub(crate) async fn push_dev_resource_patch_over_tunnel(
    tunnel: &mut DevTunnel,
    wire_bundle: &[u8],
    pair_wait: Duration,
) -> Result<DevTunnelPushOutcome> {
    let paths = crate::edge_cli::TunnelStatePaths::home();
    match push_dev_payload_to_room(
        tunnel,
        TunnelPayloadKind::ResourcePatch,
        wire_bundle,
        pair_wait,
        &paths,
    )
    .await
    {
        Ok(outcome) => Ok(outcome),
        Err(err) => Err(rebuild_gone_room(tunnel, &paths, err).await),
    }
}

pub(crate) async fn reset_dev_resources_over_tunnel(
    tunnel: &mut DevTunnel,
    pair_wait: Duration,
) -> Result<()> {
    let paths = crate::edge_cli::TunnelStatePaths::home();
    match push_dev_payload_to_room(
        tunnel,
        TunnelPayloadKind::ControlJson,
        br#"{"cmd":"reload_resources","reset":true}"#,
        pair_wait,
        &paths,
    )
    .await
    {
        Ok(outcome) if outcome.reloaded == Some(true) && outcome.persisted_clear == Some(true) => {
            Ok(())
        }
        Ok(outcome) => bail!(
            "device did not confirm persisted resource overlay reset over tunnel (reloaded={:?}, persisted_clear={:?})",
            outcome.reloaded,
            outcome.persisted_clear
        ),
        Err(err) => Err(rebuild_gone_room(tunnel, &paths, err).await),
    }
}

pub(crate) async fn push_dev_patch_over_tunnel_at(
    tunnel: &mut DevTunnel,
    dylib: &[u8],
    pair_wait: Duration,
    state_paths: Option<(&Path, &Path)>,
) -> Result<DevTunnelPushOutcome> {
    let paths = state_paths.map_or_else(crate::edge_cli::TunnelStatePaths::home, |(r, a)| {
        crate::edge_cli::TunnelStatePaths {
            rooms_dir: r.to_path_buf(),
            active_file: a.to_path_buf(),
        }
    });
    match push_dev_payload_to_room(
        tunnel,
        TunnelPayloadKind::HotDylib,
        dylib,
        pair_wait,
        &paths,
    )
    .await
    {
        Ok(outcome) => Ok(outcome),
        Err(err) => Err(rebuild_gone_room(tunnel, &paths, err).await),
    }
}

/// After `edge_room_gone`: forget the dead room, create a new one on the same relay, save it and
/// its pairing files, and switch `tunnel` to it. The device has to pair again (the old channel
/// is gone), so the push still fails, naming the new pairing link.
async fn rebuild_gone_room(
    tunnel: &mut DevTunnel,
    paths: &crate::edge_cli::TunnelStatePaths,
    err: anyhow::Error,
) -> anyhow::Error {
    if err
        .downcast_ref::<xcloom_sim::tunnel_client::EdgeRoomGone>()
        .is_none()
    {
        return err;
    }
    let err = crate::tunnel_cli::rotation::on_room_gone(paths, err);
    let host_relay = tunnel.client.relay_url().to_string();
    // The dead room's saved state is gone; the client still holds the hub's create token.
    let create_token = tunnel.client.create_room_token().map(str::to_string);
    let rebuilt = async {
        let (pair, scalar) = tunnel.client.rebuild_room().await?;
        let secret = pair
            .pair_secret
            .clone()
            .ok_or_else(|| anyhow::anyhow!("the new room has no pair secret"))?;
        crate::edge_cli::save_host_created_tunnel_room_at(
            &paths.rooms_dir,
            &crate::edge_cli::NewTunnelRoom {
                relay_url: &pair.relay_url,
                host_relay_url: Some(&host_relay),
                room_id: &pair.room_id,
                room_token: &pair.room_token,
                host_scalar: &scalar,
                pair_secret: &secret,
                local_hub: tunnel.local_relay_task.is_some(),
                create_room_token: create_token.as_deref(),
            },
        )?;
        tunnel.room_id = pair.room_id.clone();
        tunnel.pair = pair;
        tunnel_room_ready_event(tunnel, &paths.rooms_dir, true)
    }
    .await;
    match rebuilt {
        Ok(event) => err.context(format!(
            "a new room {} is ready on the same relay; pair the app again with the link in {}",
            tunnel.room_id,
            event["pair_link_file"]
                .as_str()
                .unwrap_or("the pairing file")
        )),
        Err(e2) => err.context(format!("creating a new room failed as well: {e2:#}")),
    }
}

async fn push_dev_payload_to_room(
    tunnel: &mut DevTunnel,
    kind: TunnelPayloadKind,
    payload: &[u8],
    pair_wait: Duration,
    paths: &crate::edge_cli::TunnelStatePaths,
) -> Result<DevTunnelPushOutcome> {
    if let Some(report) = tunnel
        .client
        .cloudflared_mut()
        .and_then(|cf| cf.exit_report())
    {
        bail!(
            "XCLOOM-TUNNEL-CLOUDFLARED-EXITED: {report}; the device can no longer reach room {}. Restart `xcloom dev`",
            tunnel.room_id
        );
    }
    if !tunnel.client.is_paired() {
        tunnel.client.wait_for_pair(pair_wait).await.map_err(|e| {
            anyhow::anyhow!(
                "device has not paired with room {} yet ({e:#}); launch the Debug app with the printed XCLOOM_* environment or open the pairing link printed at start",
                tunnel.room_id
            )
        })?;
    }
    let device_pub = tunnel
        .client
        .device_pubkey_x963_b64()
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("relay reported a pairing without a device key"))?;
    let (rooms, active) = (paths.rooms_dir.clone(), paths.active_file.clone());
    crate::edge_cli::approve_room_device(
        paths,
        &tunnel.room_id,
        &device_pub,
        None,
        &crate::edge_cli::trust_first_dev_device,
    )
    .await?;
    // A room about to end moves the device to its successor before anything is sealed.
    if let Some(rotated) =
        crate::tunnel_cli::rotation::rotate_room_if_due(paths, &tunnel.room_id, &mut tunnel.client)
            .await?
    {
        tunnel.room_id = rotated.pair_payload.room_id.clone();
        tunnel.pair = rotated.pair_payload;
    }
    let generation = crate::edge_cli::sync_attached_tunnel_room_state_at(
        &rooms,
        &active,
        &tunnel.room_id,
        &mut tunnel.client,
        true,
    )
    .await?;
    if let Some(sess) = tunnel.client.session_mut() {
        sess.set_tx_payload_generation(generation);
    }
    let pushed = tunnel.client.push_payload_bytes(kind, payload).await;
    crate::edge_cli::sync_attached_tunnel_room_state_at(
        &rooms,
        &active,
        &tunnel.room_id,
        &mut tunnel.client,
        false,
    )
    .await?;
    let pm = pushed?;
    Ok(match pm.device_ack {
        Some(ack) if !ack.ok => {
            let kind_str = ack.error_kind.as_deref().unwrap_or("rejected");
            let detail = ack
                .error
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("device rejected payload");
            anyhow::bail!("device rejected payload ({kind_str}): {detail}");
        }
        Some(ack) => DevTunnelPushOutcome {
            reloaded: Some(true),
            rebound_swift: ack.rebound_swift,
            rebound_objc: ack.rebound_objc,
            loaded_path: ack.loaded_path,
            push_ms: pm.elapsed_ms,
            generation,
            persisted_clear: ack.persisted_clear,
        },
        None => DevTunnelPushOutcome {
            reloaded: None,
            rebound_swift: 0,
            rebound_objc: 0,
            loaded_path: None,
            push_ms: pm.elapsed_ms,
            generation,
            persisted_clear: None,
        },
    })
}

/// Outcome of the "stored property layout changed" route (full rebuild instead of a hot patch).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct LayoutRebuildReport {
    pub rebuilt: bool,
    pub installed: bool,
    pub relaunched: bool,
    /// True only when the rebuilt app is actually running on the target.
    pub applied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Decide honestly whether a layout rebuild took effect: it only counts once the rebuilt app was
/// installed and relaunched on the target (simulator or physical device).
pub(crate) fn finalize_layout_rebuild_report(
    attempted: bool,
    rebuilt: bool,
    install: Option<std::result::Result<(), String>>,
    relaunch: Option<std::result::Result<(), String>>,
) -> LayoutRebuildReport {
    let mut r = LayoutRebuildReport {
        rebuilt,
        ..LayoutRebuildReport::default()
    };
    if !attempted {
        r.reason = Some(
            "rebuild skipped (--skip-initial-build or non-macOS host): rebuild, reinstall, and relaunch the app manually to apply the new layout"
                .into(),
        );
        return r;
    }
    if !rebuilt {
        r.reason = Some("rebuild failed: the running app still has the old layout".into());
        return r;
    }
    match install {
        None => {
            r.reason = Some(
                "rebuilt, but this target is not reinstalled automatically: restart the app to apply the new layout"
                    .into(),
            );
            return r;
        }
        Some(Err(e)) => {
            r.reason = Some(format!("rebuilt, but installing it failed: {e}"));
            return r;
        }
        Some(Ok(())) => r.installed = true,
    }
    match relaunch {
        Some(Ok(())) => {
            r.relaunched = true;
            r.applied = true;
        }
        Some(Err(e)) => r.reason = Some(format!("installed, but relaunching failed: {e}")),
        None => r.reason = Some("installed, but the app was not relaunched".into()),
    }
    r
}

/// `Build/Products/<subdir>` for the dev target: `Debug` (macOS), `Debug-iphonesimulator`, or
/// `Debug-iphoneos` (physical device / tunnel), with the repository's configured configuration.
pub(crate) fn derived_products_subdir(
    configuration: &str,
    is_macos: bool,
    is_device: bool,
) -> String {
    let cfg = if configuration.trim().is_empty() {
        "Debug"
    } else {
        configuration.trim()
    };
    if is_macos {
        cfg.to_string()
    } else if is_device {
        format!("{cfg}-iphoneos")
    } else {
        format!("{cfg}-iphonesimulator")
    }
}
