//! Fast deterministic T0 integration tests for:
//! 1. `POST /api/canvas/nodes/:id/matrix-act` (`2x2` `1x` composite PNG stitching, red overflow &
//!    truncation bounding boxes, Light vs Dark luminance contrast, and SHA-256 `"unchanged"` cell
//!    delta tracking).
//! 2. `POST /api/canvas/gestures/broadcast` (Ghost-Hand `now + 25ms` barrier-aligned multi-branch
//!    gesture broadcast, `accessibilityIdentifier` resolution across shifted layouts, normalized
//!    coordinate fallback with `"hit_mismatch": true`, and horizontal comparison strip PNG).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;
use xcloom_canvas::server::{build_canvas_router, CanvasServerState, SESSION_TOKEN_HEADER};
use xcloom_canvas::{BranchAxis, CanvasWorkspace, NodeEnvProfile};
use xcloom_sim::png_diff::{decode_png_rgba, RgbaImage};

fn crc32_ieee(parts: &[&[u8]]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for part in parts {
        for &b in *part {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
    }
    !crc
}

fn push_png_chunk(out: &mut Vec<u8>, ty: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(ty);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32_ieee(&[ty, data]).to_be_bytes());
}

fn make_solid_png_bytes(width: u32, height: u32, rgb: [u8; 3]) -> Vec<u8> {
    let row_bytes = 1 + (width as usize) * 4;
    let mut row = Vec::with_capacity(row_bytes);
    row.push(0);
    for _ in 0..width {
        row.extend_from_slice(&[rgb[0], rgb[1], rgb[2], 255]);
    }
    let mut raw = Vec::with_capacity(row_bytes * (height as usize));
    for _ in 0..height {
        raw.extend_from_slice(&row);
    }
    // Stored-block zlib stream (RFC 1950/1951): valid PNG without debug-mode deflate overhead.
    let mut zlib = Vec::with_capacity(raw.len() + 64);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let chunks: Vec<&[u8]> = raw.chunks(65_535).collect();
    for (i, blk) in chunks.iter().enumerate() {
        zlib.push(u8::from(i + 1 == chunks.len()));
        let len = blk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(blk);
    }
    let (mut s1, mut s2) = (1u32, 0u32);
    for block in raw.chunks(5552) {
        for &b in block {
            s1 += u32::from(b);
            s2 += s1;
        }
        s1 %= 65_521;
        s2 %= 65_521;
    }
    zlib.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());

    let mut ihdr = [0u8; 13];
    ihdr[..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    let mut out = Vec::with_capacity(zlib.len() + 64);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    push_png_chunk(&mut out, b"IHDR", &ihdr);
    push_png_chunk(&mut out, b"IDAT", &zlib);
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn region_mean_luma(img: &RgbaImage, x0: u32, y0: u32, w: u32, h: u32) -> f64 {
    let mut total = 0u64;
    let mut count = 0u64;
    for y in y0..(y0 + h).min(img.height) {
        for x in x0..(x0 + w).min(img.width) {
            let idx = ((y * img.width + x) * 4) as usize;
            let r = u64::from(img.pixels[idx]);
            let g = u64::from(img.pixels[idx + 1]);
            let b = u64::from(img.pixels[idx + 2]);
            total += (77 * r + 150 * g + 29 * b) >> 8;
            count += 1;
        }
    }
    (total as f64) / (count.max(1) as f64)
}

fn count_red_outline_pixels(img: &RgbaImage, x0: u32, y0: u32, w: u32, h: u32) -> usize {
    let mut reds = 0usize;
    for y in y0..(y0 + h).min(img.height) {
        for x in x0..(x0 + w).min(img.width) {
            let idx = ((y * img.width + x) * 4) as usize;
            let r = img.pixels[idx];
            let g = img.pixels[idx + 1];
            let b = img.pixels[idx + 2];
            if r >= 220 && g <= 90 && b <= 90 {
                reds += 1;
            }
        }
    }
    reds
}

#[tokio::test]
async fn matrix_act_composes_2x2_png_draws_red_boxes_and_flags_unchanged_cells() {
    let td = TempDir::new().unwrap();
    std::fs::write(td.path().join("ContentView.swift"), "import SwiftUI\n").unwrap();
    let ws = CanvasWorkspace::init_or_load(td.path(), Some("MatrixTest")).unwrap();
    let state = CanvasServerState::new(ws);
    let token = state.session_token().to_string();
    let app = build_canvas_router(state.clone());

    // Spawn an in-process loopback matrix probe server handling 3 requests:
    // 1. POST /accessibility_act (tap button)
    // 2. POST /matrix_capture (sweep #1)
    // 3. POST /matrix_capture (sweep #2: 3 cells identical, RTL cell updated)
    let probe_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let probe_port = probe_listener.local_addr().unwrap().port();
    let capture_round = Arc::new(AtomicUsize::new(0));
    let capture_round_srv = Arc::clone(&capture_round);

    let light_png = BASE64_STANDARD.encode(make_solid_png_bytes(104, 120, [242, 244, 248]));
    let compact_png = BASE64_STANDARD.encode(make_solid_png_bytes(96, 110, [240, 242, 246]));
    let dark_png = BASE64_STANDARD.encode(make_solid_png_bytes(104, 120, [18, 20, 28]));
    let rtl_png_r0 = BASE64_STANDARD.encode(make_solid_png_bytes(104, 120, [238, 240, 245]));
    let rtl_png_r1 = BASE64_STANDARD.encode(make_solid_png_bytes(104, 120, [210, 235, 220]));

    let probe_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut stream, _) = probe_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16 * 1024];
            let n = stream.read(&mut buf).await.unwrap();
            let req_txt = String::from_utf8_lossy(&buf[..n]);

            let resp_json = if req_txt.starts_with("POST /accessibility_act") {
                json!({
                    "ok": true,
                    "performed": true,
                    "resolved_by": "accessibility_id",
                    "hit_element": {
                        "id": "reveal_offer_button",
                        "role": "UIButton",
                        "label": "Reveal Offer",
                        "frame": { "x": 24.0, "y": 100.0, "w": 200.0, "h": 48.0 }
                    }
                })
            } else {
                let round = capture_round_srv.fetch_add(1, Ordering::SeqCst);
                let rtl_png = if round == 0 {
                    rtl_png_r0.clone()
                } else {
                    rtl_png_r1.clone()
                };

                json!({
                    "ok": true,
                    "single_runloop_turn": true,
                    "cells": [
                        {
                            "id": "light_standard",
                            "label": "Light 393x852",
                            "width_pt": 393,
                            "height_pt": 852,
                            "style": "light",
                            "dynamic_type": "large",
                            "direction": "ltr",
                            "png_base64": light_png,
                            "elements_count": 5,
                            "findings": []
                        },
                        {
                            "id": "compact_se",
                            "label": "Compact 375x667",
                            "width_pt": 375,
                            "height_pt": 667,
                            "style": "light",
                            "dynamic_type": "large",
                            "direction": "ltr",
                            "png_base64": compact_png,
                            "elements_count": 5,
                            "findings": [
                                {
                                    "code": "TEXT_TRUNCATION",
                                    "severity": "warning",
                                    "element_id": "offer_label",
                                    "label": "Complimentary Express Delivery",
                                    "frame": { "x": 16.0, "y": 80.0, "w": 150.0, "h": 36.0 },
                                    "message": "UILabel truncated on 375pt width",
                                    "suggestion": "Allow multiline wrapping"
                                }
                            ]
                        },
                        {
                            "id": "dark_ax_xxxl",
                            "label": "Dark + AX-XXXL",
                            "width_pt": 393,
                            "height_pt": 852,
                            "style": "dark",
                            "dynamic_type": "ax_xxxl",
                            "direction": "ltr",
                            "png_base64": dark_png,
                            "elements_count": 5,
                            "findings": [
                                {
                                    "code": "TEXT_TRUNCATION",
                                    "severity": "warning",
                                    "element_id": "offer_label",
                                    "label": "Complimentary Express Delivery",
                                    "frame": { "x": 16.0, "y": 80.0, "w": 160.0, "h": 54.0 },
                                    "message": "UILabel truncated at AX-XXXL",
                                    "suggestion": "Allow multiline wrapping"
                                }
                            ]
                        },
                        {
                            "id": "rtl",
                            "label": "RTL",
                            "width_pt": 393,
                            "height_pt": 852,
                            "style": "light",
                            "dynamic_type": "large",
                            "direction": "rtl",
                            "png_base64": rtl_png,
                            "elements_count": 5,
                            "findings": []
                        }
                    ]
                })
            };

            let body = serde_json::to_vec(&resp_json).unwrap();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
        }
    });

    // Sweep 1: action + 4-cell matrix capture
    let req1_body = serde_json::to_vec(&json!({
        "probe_port": probe_port,
        "action": {
            "op": "tap",
            "target_accessibility_id": "reveal_offer_button"
        },
        "settle": "none"
    }))
    .unwrap();
    let resp1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/canvas/nodes/root/matrix-act")
                .header("content-type", "application/json")
                .header(SESSION_TOKEN_HEADER, &token)
                .body(Body::from(req1_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let body1 = axum::body::to_bytes(resp1.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let json1: Value = serde_json::from_slice(&body1).unwrap();
    assert_eq!(json1["ok"], true);
    assert_eq!(json1["action_performed"], true);
    assert_eq!(json1["changed_cells_count"], 4);
    assert_eq!(json1["unchanged_cells_count"], 0);
    assert_eq!(json1["total_findings_count"], 2);

    // Fetch composite PNG via GET /api/canvas/nodes/root/matrix.png and inspect real pixels!
    let png_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/canvas/nodes/root/matrix.png")
                .header(SESSION_TOKEN_HEADER, &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(png_resp.status(), StatusCode::OK);
    let comp_bytes = axum::body::to_bytes(png_resp.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    let comp_img = decode_png_rgba(&comp_bytes).unwrap();
    assert!(comp_img.width > 200 && comp_img.height > 280);

    let q_light = &json1["cells"][0]["quadrant_bounds_px"];
    let q_dark = &json1["cells"][2]["quadrant_bounds_px"];
    let light_luma = region_mean_luma(
        &comp_img,
        q_light[0].as_u64().unwrap() as u32 + 12,
        q_light[1].as_u64().unwrap() as u32 + 44,
        40,
        40,
    );
    let dark_luma = region_mean_luma(
        &comp_img,
        q_dark[0].as_u64().unwrap() as u32 + 12,
        q_dark[1].as_u64().unwrap() as u32 + 88,
        40,
        24,
    );
    assert!(
        light_luma > 200.0 && dark_luma < 40.0,
        "expected distinct Light ({light_luma:.1}) vs Dark ({dark_luma:.1}) quadrant luminance"
    );

    let dark_red_px = count_red_outline_pixels(
        &comp_img,
        q_dark[0].as_u64().unwrap() as u32,
        q_dark[1].as_u64().unwrap() as u32 + 34,
        q_dark[2].as_u64().unwrap() as u32,
        q_dark[3].as_u64().unwrap() as u32 - 34,
    );
    assert!(
        dark_red_px >= 100,
        "expected red bounding box pixels drawn around truncated label in Dark + AX-XXXL quadrant, got {dark_red_px}"
    );

    // Sweep 2: no-op action -> first 3 quadrants unchanged, 4th (RTL) changed!
    let req2_body = serde_json::to_vec(&json!({
        "probe_port": probe_port,
        "settle": "none"
    }))
    .unwrap();
    let resp2 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/canvas/nodes/root/matrix-act")
                .header("content-type", "application/json")
                .header(SESSION_TOKEN_HEADER, &token)
                .body(Body::from(req2_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let json2: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp2.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(json2["unchanged_cells_count"], 3);
    assert_eq!(json2["changed_cells_count"], 1);
    assert_eq!(json2["cells"][0]["status"], "unchanged");
    assert_eq!(json2["cells"][1]["status"], "unchanged");
    assert_eq!(json2["cells"][2]["status"], "unchanged");
    assert_eq!(json2["cells"][3]["status"], "changed");

    probe_task.await.unwrap();
}

async fn spawn_branch_preview_host(
    tree_json: Value,
    rgb: [u8; 3],
    width_px: u32,
    height_px: u32,
) -> (u16, Arc<MutexVecActions>, tokio::task::JoinHandle<()>) {
    let recorded = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let rec_act = Arc::clone(&recorded);
    let png_bytes = make_solid_png_bytes(width_px, height_px, rgb);

    let router = Router::new()
        .route(
            "/tree",
            get(move || {
                let t = tree_json.clone();
                async move { Json(t) }
            }),
        )
        .route(
            "/frame",
            get(move || {
                let p = png_bytes.clone();
                async move { ([(axum::http::header::CONTENT_TYPE, "image/png")], p) }
            }),
        )
        .route(
            "/act",
            post(move |Json(payload): Json<Value>| {
                rec_act.lock().unwrap().push(payload);
                async move { Json(json!({ "ok": true })) }
            }),
        );

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (port, recorded, handle)
}

type MutexVecActions = std::sync::Mutex<Vec<Value>>;

#[tokio::test]
async fn ghost_hand_broadcast_resolves_accessibility_id_falls_back_to_norm_and_flags_hit_mismatch()
{
    let td = TempDir::new().unwrap();
    std::fs::write(td.path().join("ContentView.swift"), "import SwiftUI\n").unwrap();

    // Branch A (393x852): `checkout_btn` at (40, 200, 200x50) -> center (140, 225)
    let (port_a, acts_a, host_a) = spawn_branch_preview_host(
        json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                { "id": "checkout_btn", "role": "UIButton", "label": "Pay Now", "frame": { "x": 40, "y": 200, "w": 200, "h": 50 } }
            ]
        }),
        [235, 245, 255],
        180,
        60,
    )
    .await;

    // Branch B (375x667): layout shifted `checkout_btn` down to (20, 460, 200x50) -> center (120, 485)
    let (port_b, acts_b, host_b) = spawn_branch_preview_host(
        json!({
            "viewport": { "width": 375, "height": 667 },
            "elements": [
                { "id": "checkout_btn", "role": "UIButton", "label": "Pay Now", "frame": { "x": 20, "y": 460, "w": 200, "h": 50 } }
            ]
        }),
        [240, 252, 244],
        184,
        52,
    )
    .await;

    // Branch C (393x852): `checkout_btn` missing; normalized fallback (0.5, 0.75) = (196.5, 639) hits `cancel_btn`!
    let (port_c, acts_c, host_c) = spawn_branch_preview_host(
        json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                { "id": "cancel_btn", "role": "UIButton", "label": "Cancel Order", "frame": { "x": 100, "y": 600, "w": 200, "h": 60 } }
            ]
        }),
        [255, 240, 240],
        180,
        60,
    )
    .await;

    let mut ws = CanvasWorkspace::init_or_load(td.path(), Some("BroadcastRoot")).unwrap();
    let branch_b = ws
        .fork_node(
            "root",
            Some("Branch B Compact"),
            BranchAxis::Variant,
            Some(NodeEnvProfile {
                width_pt: 375,
                height_pt: 667,
                ..NodeEnvProfile::default()
            }),
            None,
        )
        .unwrap();
    let branch_c = ws
        .fork_node(
            "root",
            Some("Branch C Redesigned"),
            BranchAxis::Variant,
            None,
            None,
        )
        .unwrap();

    ws.get_node_mut("root").unwrap().control_port = Some(port_a);
    ws.get_node_mut(&branch_b.id).unwrap().control_port = Some(port_b);
    ws.get_node_mut(&branch_c.id).unwrap().control_port = Some(port_c);
    ws.save().unwrap();

    let state = CanvasServerState::new(ws);
    let token = state.session_token().to_string();
    let app = build_canvas_router(state);

    let bcast_payload = serde_json::to_vec(&json!({
        "node_ids": ["root", branch_b.id, branch_c.id],
        "target_accessibility_id": "checkout_btn",
        "align_delay_ms": 10,
        "gesture": {
            "kind": "tap",
            "x": 0.5,
            "y": 0.75
        }
    }))
    .unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/canvas/gestures/broadcast")
                .header("content-type", "application/json")
                .header(SESSION_TOKEN_HEADER, &token)
                .body(Body::from(bcast_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();

    assert_eq!(body["ok"], true);
    assert_eq!(body["hit_mismatch"], true);
    let nodes = body["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 3);

    // Branch A hit `checkout_btn` at (140, 225)
    assert_eq!(nodes[0]["resolved_by"], "accessibility_id");
    assert_eq!(nodes[0]["hit_mismatch"], false);
    assert_eq!(nodes[0]["mapped_gesture"]["start_x_pt"], 140.0);
    assert_eq!(nodes[0]["mapped_gesture"]["start_y_pt"], 225.0);

    // Branch B hit `checkout_btn` at its shifted layout position (120, 485)
    assert_eq!(nodes[1]["resolved_by"], "accessibility_id");
    assert_eq!(nodes[1]["hit_mismatch"], false);
    assert_eq!(nodes[1]["mapped_gesture"]["start_x_pt"], 120.0);
    assert_eq!(nodes[1]["mapped_gesture"]["start_y_pt"], 485.0);

    // Branch C fell back to normalized (0.5, 0.75) -> hit `cancel_btn` -> flagged mismatch!
    assert_eq!(nodes[2]["resolved_by"], "normalized_fallback");
    assert_eq!(nodes[2]["hit_mismatch"], true);
    assert_eq!(nodes[2]["hit_element"]["id"], "cancel_btn");

    assert_eq!(acts_a.lock().unwrap().len(), 1);
    assert_eq!(acts_b.lock().unwrap().len(), 1);
    assert_eq!(acts_c.lock().unwrap().len(), 1);

    // Fetch horizontal comparison strip PNG and verify real stitched pixels!
    let strip_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/canvas/gestures/broadcast/latest.png")
                .header(SESSION_TOKEN_HEADER, &token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(strip_resp.status(), StatusCode::OK);
    let strip_bytes = axum::body::to_bytes(strip_resp.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    let strip_img = decode_png_rgba(&strip_bytes).unwrap();
    assert_eq!(
        strip_img.width,
        12 * 2 + 180 + 184 + 180 + 12 * 2,
        "horizontal strip width must equal sum of 3 panels + padding/gaps"
    );
    assert_eq!(strip_img.height, 12 * 2 + 60 + 34);

    host_a.abort();
    host_b.abort();
    host_c.abort();
}
