//! Multi-surface board composition (`compose-board`), ephemeral loopback chaos-proxy
//! verification (`chaos-check`), and scripted `SystemScenario` execution (`scenario`).

use super::fs_safety::read_regular_file_no_follow;
use super::MAX_CONFIG_JSON_BYTES;
use crate::feel_cli::decode_png_file_to_rgba8;
use anyhow::{bail, Context, Result};
use axum::routing::get;
use axum::Router;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use xcloom_sandbox::{
    compose_multi_surface_board, decode_bmp_to_rgba, decode_wav_pcm16, BoardComposeOptions,
    BoardImageFormat, ChaosProxyServer, NetworkProfile, RgbaFrame, ScenarioExecutor,
    SurfaceCapture, SurfaceFrameSet, SystemScenario, VirtualPeripheralController, MAX_WAV_BYTES,
};

fn load_surface_capture(
    manifest_dir: &Path,
    entry: Option<&Value>,
    label: &str,
) -> Result<SurfaceCapture> {
    let Some(val) = entry else {
        return Ok(SurfaceCapture::unavailable(format!(
            "surface '{label}' omitted from manifest"
        )));
    };
    if val.is_null() {
        return Ok(SurfaceCapture::unavailable(format!(
            "surface '{label}' marked unavailable in manifest"
        )));
    }
    let path_str = if let Some(s) = val.as_str() {
        s
    } else if let Some(obj) = val.as_object() {
        if let Some(reason) = obj.get("unavailable").and_then(Value::as_str) {
            return Ok(SurfaceCapture::unavailable(reason));
        }
        if let Some(reason) = obj.get("reason").and_then(Value::as_str)
            && obj.get("state").and_then(Value::as_str) == Some("unavailable")
        {
            return Ok(SurfaceCapture::unavailable(reason));
        }
        match obj.get("path").and_then(Value::as_str) {
            Some(p) if !p.trim().is_empty() => p,
            _ => {
                return Ok(SurfaceCapture::unavailable(format!(
                    "surface '{label}' has no capture path in manifest"
                )));
            }
        }
    } else {
        bail!(
            "invalid manifest entry for surface '{label}': expected string path, object, or null"
        );
    };

    if path_str.trim().is_empty() {
        bail!(
            "surface '{label}' specifies an empty image path; omit the key or set it to null to mark unavailable"
        );
    }
    let candidate = PathBuf::from(path_str);
    let resolved = if candidate.is_absolute() {
        candidate
    } else {
        manifest_dir.join(candidate)
    };
    if !resolved.is_file() {
        bail!(
            "surface '{label}' image file not found at {}",
            resolved.display()
        );
    }

    let ext = resolved
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let frame = if ext == "bmp" {
        let bytes =
            fs::read(&resolved).with_context(|| format!("reading BMP {}", resolved.display()))?;
        decode_bmp_to_rgba(&bytes)
            .with_context(|| format!("decoding BMP {}", resolved.display()))?
    } else {
        let (w, h, rgba) = decode_png_file_to_rgba8(&resolved)?;
        RgbaFrame::new(w, h, rgba)?
    };
    Ok(SurfaceCapture::Captured(frame))
}

pub(super) fn execute_compose_board(
    manifest_path: &Path,
    out: &Path,
    padding: u32,
) -> Result<(Value, Option<String>)> {
    if !manifest_path.is_file() {
        bail!("board manifest not found: {}", manifest_path.display());
    }
    let raw = fs::read_to_string(manifest_path)
        .with_context(|| format!("reading board manifest {}", manifest_path.display()))?;
    let doc: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing board manifest JSON {}", manifest_path.display()))?;
    let surfaces_obj = doc.get("surfaces").unwrap_or(&doc);
    let manifest_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));

    let frame_set = SurfaceFrameSet::all_unavailable("uninitialized")
        .with_main_app(load_surface_capture(
            manifest_dir,
            surfaces_obj.get("main_app"),
            "main_app",
        )?)
        .with_dynamic_island(load_surface_capture(
            manifest_dir,
            surfaces_obj.get("dynamic_island"),
            "dynamic_island",
        )?)
        .with_lock_screen_live_activity(load_surface_capture(
            manifest_dir,
            surfaces_obj.get("lock_screen_live_activity"),
            "lock_screen_live_activity",
        )?)
        .with_home_widget(load_surface_capture(
            manifest_dir,
            surfaces_obj.get("home_widget"),
            "home_widget",
        )?);

    let board = compose_multi_surface_board(
        &frame_set,
        BoardComposeOptions {
            padding,
            background_rgba: [0, 0, 0, 0],
            format: BoardImageFormat::Png,
        },
    )?;

    let mut wrote_output = false;
    let mut output_bytes = 0usize;
    let (composite_state, composite_dims, composite_reason) = match &board.composite {
        SurfaceCapture::Captured(frame) => {
            if let Some(ref encoded) = board.encoded_bytes {
                if let Some(parent) = out.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent).with_context(|| {
                        format!("creating output directory {}", parent.display())
                    })?;
                }
                fs::write(out, encoded)
                    .with_context(|| format!("writing composite board {}", out.display()))?;
                wrote_output = true;
                output_bytes = encoded.len();
            }
            ("captured", Some(json!([frame.width, frame.height])), None)
        }
        SurfaceCapture::Unavailable { reason } => ("unavailable", None, Some(reason.clone())),
    };

    let captured_count = board.captured_count();
    let unavailable_count = board.unavailable_surfaces().len();
    let unavailable_err = if captured_count == 0 {
        Some("composite board unavailable: 0 captured surfaces; no output written".to_string())
    } else {
        None
    };
    Ok((
        json!({
            "ok": captured_count > 0,
            "manifest": manifest_path,
            "out": out,
            "wrote_output": wrote_output,
            "output_bytes": output_bytes,
            "captured_count": captured_count,
            "unavailable_count": unavailable_count,
            "no_overlaps": board.verify_no_overlaps(),
            "composite": {
                "state": composite_state,
                "dimensions": composite_dims,
                "reason": composite_reason,
            },
            "slots": board.slots,
        }),
        unavailable_err,
    ))
}

pub(super) async fn execute_chaos_check(
    mode: &str,
    fault_status: u16,
    cut_bytes: usize,
    delay_ms: u64,
    drop_every: usize,
) -> Result<Value> {
    let payload_len = cut_bytes.saturating_add(512).max(1024);
    let upstream_payload = "X".repeat(payload_len);

    let canonical_mode = match mode {
        "reset" => "tcp-reset",
        "deterministic-drop" => "drop",
        other => other,
    };

    let profile = match canonical_mode {
        "clean" => NetworkProfile::Clean,
        "http-fault" => {
            if !(400..=599).contains(&fault_status) {
                bail!("http-fault status must be in 400..=599 (got {fault_status})");
            }
            NetworkProfile::HttpFault {
                path_prefix: "/check".to_string(),
                status_code: fault_status,
                body: format!("{{\"fault_status\":{fault_status}}}").into_bytes(),
            }
        }
        "mid-stream-cut" => NetworkProfile::MidStreamCut {
            cut_after_bytes: cut_bytes,
        },
        "blackhole" => NetworkProfile::Blackhole,
        "tcp-reset" => NetworkProfile::BlackholeReset,
        "latency" => {
            if delay_ms == 0 || delay_ms > 30_000 {
                bail!("latency --delay-ms must be in 1..=30000 (got {delay_ms})");
            }
            NetworkProfile::Latency {
                path_prefix: "/check".to_string(),
                delay_ms,
            }
        }
        "drop" => {
            if drop_every == 0 || drop_every > 100 {
                bail!("drop --drop-every must be in 1..=100 (got {drop_every})");
            }
            NetworkProfile::DeterministicDrop {
                drop_every_nth: drop_every,
            }
        }
        other => bail!(
            "unsupported chaos-check mode '{other}'; expected one of: clean, http-fault, mid-stream-cut, blackhole, tcp-reset, latency, drop"
        ),
    };

    let upstream_body = upstream_payload.clone();
    let upstream_app = Router::new().route(
        "/check",
        get(move || {
            let body = upstream_body.clone();
            async move { body }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("binding ephemeral chaos-check upstream listener")?;
    let upstream_addr = listener.local_addr()?;
    let (up_shutdown_tx, up_shutdown_rx) = oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        let srv = axum::serve(listener, upstream_app).with_graceful_shutdown(async move {
            let _ = up_shutdown_rx.await;
        });
        let _ = srv.await;
    });

    let proxy = ChaosProxyServer::start(
        format!("http://127.0.0.1:{}", upstream_addr.port()),
        profile.clone(),
    )
    .await?;

    let mut client_builder = xcloom_core::http_client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0);
    if canonical_mode == "blackhole" {
        client_builder = client_builder.timeout(Duration::from_millis(150));
    }
    let client = client_builder
        .build()
        .context("building loopback HTTP client for chaos-check")?;
    let url = format!("{}/check", proxy.base_url());

    let mut observed_status: Option<u16> = None;
    let mut observed_bytes: usize = 0;
    let mut transport_error = false;
    let mut timed_out = false;
    let mut error_detail: Option<String> = None;
    let mut drop_successes: usize = 0;
    let started = std::time::Instant::now();

    let attempts = if canonical_mode == "drop" {
        drop_every
    } else {
        1
    };
    for attempt in 1..=attempts {
        observed_status = None;
        observed_bytes = 0;
        transport_error = false;
        timed_out = false;
        error_detail = None;
        let resp_result = client
            .get(&url)
            .header(reqwest::header::CONNECTION, "close")
            .send()
            .await;
        match resp_result {
            Ok(mut resp) => {
                observed_status = Some(resp.status().as_u16());
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            observed_bytes = observed_bytes.saturating_add(chunk.len());
                        }
                        Ok(None) => break,
                        Err(err) => {
                            transport_error = true;
                            timed_out = err.is_timeout();
                            error_detail = Some(err.to_string());
                            break;
                        }
                    }
                }
                if canonical_mode == "drop"
                    && attempt < drop_every
                    && observed_status == Some(200)
                    && observed_bytes == payload_len
                    && !transport_error
                {
                    drop_successes += 1;
                }
            }
            Err(err) => {
                transport_error = true;
                timed_out = err.is_timeout();
                error_detail = Some(err.to_string());
            }
        }
    }
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let stats = proxy.stats();
    proxy.shutdown().await;
    let _ = up_shutdown_tx.send(());
    let _ = upstream_task.await;

    let verified = match canonical_mode {
        "clean" => {
            observed_status == Some(200)
                && observed_bytes == payload_len
                && !transport_error
                && stats.forwarded_requests == 1
        }
        "http-fault" => observed_status == Some(fault_status) && stats.http_faults == 1,
        "mid-stream-cut" => {
            transport_error && observed_bytes == cut_bytes && stats.mid_stream_cuts == 1
        }
        "blackhole" => {
            observed_status.is_none()
                && transport_error
                && timed_out
                && stats.blackhole_stalls == 1
                && stats.blackhole_resets == 0
        }
        "tcp-reset" => {
            observed_status.is_none()
                && transport_error
                && !timed_out
                && stats.blackhole_resets == 1
        }
        "latency" => {
            observed_status == Some(200)
                && observed_bytes == payload_len
                && !transport_error
                && stats.latency_injections == 1
                && elapsed_ms >= delay_ms.saturating_sub(15)
        }
        "drop" => {
            observed_status.is_none()
                && transport_error
                && !timed_out
                && drop_successes == drop_every.saturating_sub(1)
                && stats.deterministic_drops == 1
                && stats.forwarded_requests == (drop_every.saturating_sub(1)) as u64
        }
        _ => false,
    };

    if !verified {
        bail!(
            "chaos-check mode '{mode}' failed verification (status={observed_status:?}, bytes={observed_bytes}, elapsed_ms={elapsed_ms}, transport_error={transport_error}, timed_out={timed_out}, stats={stats:?})"
        );
    }

    Ok(json!({
        "ok": true,
        "mode": canonical_mode,
        "verified": verified,
        "profile": profile,
        "observed_status": observed_status,
        "observed_bytes": observed_bytes,
        "expected_upstream_bytes": payload_len,
        "elapsed_ms": elapsed_ms,
        "transport_error": transport_error,
        "timed_out": timed_out,
        "error_detail": error_detail,
        "stats": stats,
    }))
}

pub(super) async fn execute_sandbox_scenario(
    scenario_path: &Path,
    vp_dir: &Path,
    audio_wav: Option<&Path>,
    camera_image: Option<&Path>,
    upstream_url: Option<&str>,
) -> Result<Value> {
    let raw_bytes = read_regular_file_no_follow(scenario_path, MAX_CONFIG_JSON_BYTES, "scenario")?;
    let scenario: SystemScenario = serde_json::from_slice(&raw_bytes)
        .with_context(|| format!("parsing SystemScenario JSON {}", scenario_path.display()))?;
    scenario.validate()?;

    let vp = VirtualPeripheralController::new(vp_dir)?;
    let (env_key, env_val) = vp.env_var();

    let staged_audio = if let Some(wav_path) = audio_wav {
        let wav_bytes = read_regular_file_no_follow(wav_path, MAX_WAV_BYTES, "audio-wav")?;
        let wav = decode_wav_pcm16(&wav_bytes)
            .with_context(|| format!("decoding WAV {}", wav_path.display()))?;
        Some(vp.write_audio_wav(&wav)?)
    } else {
        None
    };

    let staged_camera = if let Some(img_path) = camera_image {
        let meta = fs::symlink_metadata(img_path)
            .with_context(|| format!("stat camera image {}", img_path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!(
                "refusing non-regular or symlink camera image {}",
                img_path.display()
            );
        }
        let is_bmp = img_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("bmp"));
        let (w, h, rgba) = if is_bmp {
            let bmp_bytes = fs::read(img_path)
                .with_context(|| format!("reading BMP {}", img_path.display()))?;
            let frame = decode_bmp_to_rgba(&bmp_bytes)
                .with_context(|| format!("decoding BMP {}", img_path.display()))?;
            (frame.width, frame.height, frame.rgba)
        } else {
            decode_png_file_to_rgba8(img_path)?
        };
        Some(vp.write_camera_rgba(w, h, &rgba)?)
    } else {
        None
    };

    let mut ephemeral_upstream = None;
    let effective_upstream =
        if let Some(url) = upstream_url.map(str::trim).filter(|s| !s.is_empty()) {
            url.to_string()
        } else {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .context("binding ephemeral scenario upstream listener")?;
            let addr = listener.local_addr()?;
            let (tx, rx) = oneshot::channel::<()>();
            let app = Router::new().route("/health", get(|| async { "ok" }));
            let handle = tokio::spawn(async move {
                let srv = axum::serve(listener, app).with_graceful_shutdown(async move {
                    let _ = rx.await;
                });
                let _ = srv.await;
            });
            ephemeral_upstream = Some((tx, handle));
            format!("http://127.0.0.1:{}", addr.port())
        };

    let proxy = ChaosProxyServer::start(&effective_upstream, NetworkProfile::Clean).await?;
    let proxy_base_url = proxy.base_url();
    let mut executor = ScenarioExecutor::new(&proxy, &vp);
    let timeline = executor.run_all(&scenario)?;
    let final_state = executor.state().clone();
    let proxy_stats = proxy.stats();
    proxy.shutdown().await;
    if let Some((tx, handle)) = ephemeral_upstream {
        let _ = tx.send(());
        let _ = handle.await;
    }

    Ok(json!({
        "ok": true,
        "name": scenario.name,
        "scenario_path": scenario_path,
        "vp_dir": vp.dir(),
        "vp_env": { env_key: env_val },
        "proxy_base_url": proxy_base_url,
        "upstream_url": effective_upstream,
        "staged_audio_wav": staged_audio,
        "staged_camera_rgba": staged_camera,
        "step_count": timeline.len(),
        "timeline": timeline,
        "final_state": final_state,
        "proxy_stats": proxy_stats,
    }))
}
