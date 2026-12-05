//! E2EE tunnel transport for `xcloom device tree / screenshot / tap / type / swipe / act --room-id`.
//!
//! Routes UI inspection and control directly to the in-app `XCLoomHotAgent` over the paired
//! E2EE HTTPS/2 relay room without requiring USB, CoreDevice, or `XCLoomDeviceRunner`.

use crate::args::{DeviceActArgs, DeviceRunnerArgs};
use crate::device_cli::parse_device_tap_target;
use crate::tunnel_cli::{
    approve_room_device, load_attachable_tunnel_room_from_paths, pairing::tty_confirm_device,
    persistent_scalar_for_host_pubkey, rotation, sync_room_tx_state_at, TunnelStatePaths,
};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use xcloom_core::edge_tunnel::decode_b64_flexible;
use xcloom_sim::TunnelPayloadKind;

const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// Tunnel connection parameters extracted from [`DeviceRunnerArgs`] when `--room-id` is passed.
#[derive(Debug, Clone)]
pub(crate) struct TunnelDeviceOptions {
    pub(crate) room_id: String,
    pub(crate) accept_device: Option<String>,
    pub(crate) ack_timeout: Duration,
}

impl TunnelDeviceOptions {
    pub(crate) fn from_runner_args(args: &DeviceRunnerArgs) -> Option<Self> {
        let room_id = args
            .room_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?
            .to_string();
        Some(Self {
            room_id,
            accept_device: args
                .accept_device
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
            ack_timeout: Duration::from_secs(args.ack_timeout_secs.max(1)),
        })
    }
}

/// Send one encrypted JSON control command (`tree`, `screenshot`, `act`) to a paired device room,
/// synchronizing `next_tx_seq` under the per-room advisory lock so concurrent CLI invocations
/// never collide with `xcloom preview --live` or `xcloom branch switch-device`.
pub(crate) async fn send_tunnel_control_cmd_at(
    opts: &TunnelDeviceOptions,
    cmd: &Value,
    expected_kind: &str,
    paths: &TunnelStatePaths,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<(u64, String, String, Value)> {
    send_tunnel_control_cmd_inner(opts, cmd, expected_kind, paths, confirm)
        .await
        .map_err(|err| rotation::on_room_gone(paths, err))
}

async fn send_tunnel_control_cmd_inner(
    opts: &TunnelDeviceOptions,
    cmd: &Value,
    expected_kind: &str,
    paths: &TunnelStatePaths,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<(u64, String, String, Value)> {
    let rid = opts.room_id.trim();
    if rid.is_empty() {
        bail!("--room-id must not be empty");
    }
    let room = load_attachable_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, rid)?;
    let persistent_scalar =
        persistent_scalar_for_host_pubkey(paths, &room.host_kp.public_key_x963_b64());
    let mut client =
        rotation::saved_room_client(&room.relay_url, room.create_room_token.as_deref())?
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
        .with_context(|| format!("device is not paired with tunnel room {rid}"))?;
    let device_pub = client
        .device_pubkey_x963_b64()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("relay reported a pairing without a device key"))?;
    let device_fp = approve_room_device(
        paths,
        rid,
        &device_pub,
        opts.accept_device.as_deref(),
        confirm,
    )
    .await?;
    let rotated = rotation::rotate_room_if_due(paths, rid, &mut client).await?;
    let active_room_id = rotated
        .as_ref()
        .map_or_else(|| rid.to_string(), |r| r.pair_payload.room_id.clone());

    // Reserve monotonic next_tx_seq under advisory room lock (without burning patch generations).
    sync_room_tx_state_at(
        &paths.rooms_dir,
        &paths.active_file,
        &active_room_id,
        &mut client,
        true,
        false,
    )
    .await?;
    if let Some(sess) = client.session_mut() {
        sess.set_tx_payload_generation(None);
    }

    let payload = serde_json::to_vec(cmd)?;
    let metrics = client
        .push_payload_bytes(TunnelPayloadKind::ControlJson, &payload)
        .await?;
    let _ = sync_room_tx_state_at(
        &paths.rooms_dir,
        &paths.active_file,
        &active_room_id,
        &mut client,
        false,
        false,
    )
    .await;

    let reply = crate::preview_live::artifacts::wait_for_shared_inbox_json_reply(
        paths,
        &active_room_id,
        &mut client,
        metrics.seq,
        expected_kind,
        opts.ack_timeout,
    )
    .await?;
    Ok((metrics.seq, active_room_id, device_fp, reply))
}

fn decode_png_from_ack(ack: &Value) -> Result<(Vec<u8>, u32, u32)> {
    let raw_b64 = ack
        .get("screenshot_png_base64")
        .or_else(|| ack.get("value"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!("device screenshot reply contained neither `screenshot_png_base64` nor `value`")
        })?;
    let clean_b64: String = raw_b64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let bytes = decode_b64_flexible(&clean_b64).context("decoding base64 PNG from device reply")?;
    if bytes.len() < 24 || bytes[..8] != PNG_MAGIC {
        bail!(
            "device screenshot reply is not a valid PNG image ({} bytes)",
            bytes.len()
        );
    }
    let (width, height) = if &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        (w, h)
    } else {
        let w = ack["viewport"]["width"].as_f64().unwrap_or(0.0).round() as u32;
        let h = ack["viewport"]["height"].as_f64().unwrap_or(0.0).round() as u32;
        (w, h)
    };
    Ok((bytes, width, height))
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("screenshot.png");
    let tmp = path.with_file_name(format!(".{fname}.tmp.{}.{nonce}", std::process::id()));
    let mut f = fs::File::create(&tmp)
        .with_context(|| format!("creating temp screenshot file {}", tmp.display()))?;
    f.write_all(bytes)?;
    crate::durable::sync_to_disk(&f)?;
    drop(f);
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("renaming screenshot into {}", path.display()));
    }
    Ok(())
}

/// Format an in-app `XCLoomHotAgent` tree payload into a concise human-readable element listing.
pub(crate) fn render_tunnel_tree_text(tree: &Value) -> String {
    let mut out = String::new();
    if let (Some(w), Some(h)) = (
        tree["viewport"]["width"].as_f64(),
        tree["viewport"]["height"].as_f64(),
    ) {
        out.push_str(&format!("viewport: {w:.0}x{h:.0}\n"));
    }
    if let Some(elements) = tree.get("elements").and_then(Value::as_array) {
        for el in elements {
            let id = el.get("id").and_then(Value::as_str).unwrap_or("");
            let role = el
                .get("role")
                .or_else(|| el.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("View");
            let label = el
                .get("label")
                .or_else(|| el.get("title"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let ident = el.get("identifier").and_then(Value::as_str).unwrap_or("");
            let frame_s = match (
                el["frame"]["x"].as_f64(),
                el["frame"]["y"].as_f64(),
                el["frame"]["width"].as_f64(),
                el["frame"]["height"].as_f64(),
            ) {
                (Some(x), Some(y), Some(w), Some(h)) => format!(" ({x:.0},{y:.0} {w:.0}x{h:.0})"),
                _ => String::new(),
            };
            let mut line = format!("{id} [{role}]");
            if !label.is_empty() {
                line.push_str(&format!(" \"{label}\""));
            }
            if !ident.is_empty() && ident != label {
                line.push_str(&format!(" id={ident}"));
            }
            line.push_str(&frame_s);
            line.push('\n');
            out.push_str(&line);
        }
    }
    out
}

pub(crate) async fn execute_tunnel_tree_at(
    opts: &TunnelDeviceOptions,
    paths: &TunnelStatePaths,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<Value> {
    let (ack_seq, room_id, fp, mut reply) =
        send_tunnel_control_cmd_at(opts, &json!({ "cmd": "tree" }), "tree", paths, confirm).await?;
    let compact = render_tunnel_tree_text(&reply);
    if let Some(obj) = reply.as_object_mut() {
        obj.insert("ack_seq".into(), json!(ack_seq));
        obj.insert("room_id".into(), json!(room_id));
        obj.insert("device_fingerprint".into(), json!(fp));
        obj.insert("compact_tree".into(), json!(compact));
    }
    Ok(reply)
}

pub(crate) async fn execute_tunnel_screenshot_at(
    opts: &TunnelDeviceOptions,
    out: &Path,
    paths: &TunnelStatePaths,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<Value> {
    let (ack_seq, room_id, fp, reply) = send_tunnel_control_cmd_at(
        opts,
        &json!({ "cmd": "screenshot" }),
        "screenshot",
        paths,
        confirm,
    )
    .await?;
    let (png_bytes, width, height) = decode_png_from_ack(&reply)?;
    write_bytes_atomic(out, &png_bytes)?;
    Ok(json!({
        "ok": true,
        "out": out,
        "path": out,
        "bytes": png_bytes.len(),
        "width": width,
        "height": height,
        "ack_seq": ack_seq,
        "room_id": room_id,
        "device_fingerprint": fp,
    }))
}

pub(crate) async fn execute_tunnel_act_at(
    opts: &TunnelDeviceOptions,
    cmd_body: Value,
    screenshot_out: Option<&Path>,
    paths: &TunnelStatePaths,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<Value> {
    let (ack_seq, room_id, fp, mut reply) =
        send_tunnel_control_cmd_at(opts, &cmd_body, "act", paths, confirm).await?;
    if let Some(out_p) = screenshot_out {
        let (png_bytes, width, height) = decode_png_from_ack(&reply)?;
        write_bytes_atomic(out_p, &png_bytes)?;
        if let Some(obj) = reply.as_object_mut() {
            obj.insert("screenshot_out".into(), json!(out_p));
            obj.insert("screenshot_bytes".into(), json!(png_bytes.len()));
            obj.insert("screenshot_width".into(), json!(width));
            obj.insert("screenshot_height".into(), json!(height));
        }
    }
    let compact = reply
        .get("tree")
        .map(render_tunnel_tree_text)
        .unwrap_or_default();
    if let Some(obj) = reply.as_object_mut() {
        obj.insert("ack_seq".into(), json!(ack_seq));
        obj.insert("room_id".into(), json!(room_id));
        obj.insert("device_fingerprint".into(), json!(fp));
        if !compact.is_empty() {
            obj.insert("compact_tree".into(), json!(compact));
        }
    }
    Ok(reply)
}

pub(crate) fn build_tunnel_tap_cmd(target: &str, no_tree: bool) -> Value {
    let (tgt, px, py) = parse_device_tap_target(Some(target), None, None);
    let mut m = Map::new();
    m.insert("cmd".into(), json!("act"));
    m.insert("op".into(), json!("tap"));
    if let Some(t) = tgt {
        m.insert("target".into(), json!(t));
    }
    if let (Some(x), Some(y)) = (px, py) {
        m.insert("x".into(), json!(x));
        m.insert("y".into(), json!(y));
    }
    m.insert("returnTree".into(), json!(!no_tree));
    Value::Object(m)
}

pub(crate) fn build_tunnel_type_cmd(text: &str, target: Option<&str>, no_tree: bool) -> Value {
    let (tgt, px, py) = parse_device_tap_target(target, None, None);
    let mut m = Map::new();
    m.insert("cmd".into(), json!("act"));
    m.insert("op".into(), json!("type"));
    m.insert("text".into(), json!(text));
    if let Some(t) = tgt {
        m.insert("target".into(), json!(t));
    }
    if let (Some(x), Some(y)) = (px, py) {
        m.insert("x".into(), json!(x));
        m.insert("y".into(), json!(y));
    }
    m.insert("returnTree".into(), json!(!no_tree));
    Value::Object(m)
}

pub(crate) fn build_tunnel_swipe_cmd(direction: &str, distance: f64, no_tree: bool) -> Value {
    json!({
        "cmd": "act",
        "op": "swipe",
        "direction": direction.trim().to_ascii_lowercase(),
        "distance": distance,
        "returnTree": !no_tree,
    })
}

pub(crate) fn build_tunnel_act_cmd(a: &DeviceActArgs) -> Value {
    let mut m = Map::new();
    m.insert("cmd".into(), json!("act"));
    m.insert("op".into(), json!(a.op));
    if let Some(ref t) = a.target {
        m.insert("target".into(), json!(t));
    }
    if let Some(x) = a.x {
        m.insert("x".into(), json!(x));
    }
    if let Some(y) = a.y {
        m.insert("y".into(), json!(y));
    }
    if let Some(tx) = a.to_x {
        m.insert("toX".into(), json!(tx));
    }
    if let Some(ty) = a.to_y {
        m.insert("toY".into(), json!(ty));
    }
    if let Some(d) = a.duration_secs {
        m.insert("duration".into(), json!(d));
    }
    if let Some(ref txt) = a.text {
        m.insert("text".into(), json!(txt));
    }
    if let Some(ref btn) = a.button {
        m.insert("button".into(), json!(btn));
    }
    m.insert("returnTree".into(), json!(!a.no_tree));
    m.insert(
        "includeScreenshot".into(),
        json!(a.screenshot_out.is_some()),
    );
    Value::Object(m)
}

pub(crate) async fn run_tunnel_tree(opts: &TunnelDeviceOptions, as_json: bool) -> Result<()> {
    let paths = TunnelStatePaths::home();
    let val = execute_tunnel_tree_at(opts, &paths, &tty_confirm_device).await?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&val)?);
    } else if let Some(ct) = val.get("compact_tree").and_then(Value::as_str) {
        print!("{ct}");
    } else {
        println!("{}", serde_json::to_string_pretty(&val)?);
    }
    Ok(())
}

pub(crate) async fn run_tunnel_screenshot(
    opts: &TunnelDeviceOptions,
    out: &Path,
    as_json: bool,
) -> Result<()> {
    let paths = TunnelStatePaths::home();
    let val = execute_tunnel_screenshot_at(opts, out, &paths, &tty_confirm_device).await?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&val)?);
    } else {
        println!(
            "xcloom device screenshot (room {}): wrote {} ({} bytes, {}x{})",
            val["room_id"].as_str().unwrap_or(""),
            out.display(),
            val["bytes"].as_u64().unwrap_or(0),
            val["width"].as_u64().unwrap_or(0),
            val["height"].as_u64().unwrap_or(0),
        );
    }
    Ok(())
}

pub(crate) async fn run_tunnel_act(
    opts: &TunnelDeviceOptions,
    op_label: &str,
    cmd_body: Value,
    screenshot_out: Option<&Path>,
    as_json: bool,
) -> Result<()> {
    let paths = TunnelStatePaths::home();
    let val =
        execute_tunnel_act_at(opts, cmd_body, screenshot_out, &paths, &tty_confirm_device).await?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&val)?);
    } else {
        let detail = val.get("detail").and_then(Value::as_str).unwrap_or("ok");
        println!(
            "xcloom device {op_label} (room {}): {detail}",
            val["room_id"].as_str().unwrap_or("")
        );
        if let Some(ct) = val.get("compact_tree").and_then(Value::as_str) {
            print!("{ct}");
        }
    }
    Ok(())
}
