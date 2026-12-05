//! Deterministic T0 unit tests for `MatrixProbeClient` over loopback TCP and Unix domain sockets.

use super::*;
use crate::png_diff::{encode_png_rgba, RgbaImage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn mini_png(r: u8, g: u8, b: u8) -> String {
    let png = encode_png_rgba(&RgbaImage {
        width: 8,
        height: 8,
        pixels: [r, g, b, 255].repeat(64),
    })
    .unwrap();
    BASE64_STANDARD.encode(png)
}

#[tokio::test]
async fn matrix_probe_client_roundtrips_capture_and_accessibility_act_over_tcp() {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 8192];
            let n = sock.read(&mut req_buf).await.unwrap();
            let req_str = String::from_utf8_lossy(&req_buf[..n]);
            assert!(
                req_str.contains(&format!("Host: 127.0.0.1:{port}\r\n")),
                "expected Host: 127.0.0.1:{port}, got:\n{req_str}"
            );
            assert!(
                req_str.contains("Authorization: Bearer test-matrix-token-123\r\n"),
                "expected Authorization: Bearer header, got:\n{req_str}"
            );
            let body_json = if req_str.starts_with("POST /accessibility_act") {
                json!({
                    "ok": true,
                    "performed": true,
                    "resolved_by": "accessibility_id",
                    "hit_element": {
                        "id": "reveal_btn",
                        "role": "UIButton",
                        "label": "Reveal",
                        "frame": { "x": 20.0, "y": 100.0, "w": 180.0, "h": 48.0 }
                    }
                })
            } else {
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
                            "png_base64": mini_png(245, 245, 250),
                            "elements_count": 4,
                            "findings": []
                        },
                        {
                            "id": "dark_ax_xxxl",
                            "label": "Dark + AX-XXXL",
                            "width_pt": 393,
                            "height_pt": 852,
                            "style": "dark",
                            "dynamic_type": "ax_xxxl",
                            "direction": "ltr",
                            "png_base64": mini_png(20, 22, 28),
                            "elements_count": 4,
                            "text_elements_count": 3,
                            "truncation_unchecked_text_count": 2,
                            "findings": [
                                {
                                    "code": "TEXT_TRUNCATION",
                                    "severity": "warning",
                                    "element_id": "offer_label",
                                    "role": "UILabel",
                                    "label": "Long Offer",
                                    "frame": { "x": 16.0, "y": 200.0, "w": 361.0, "h": 44.0 },
                                    "message": "UILabel truncated",
                                    "suggestion": "Allow multiline"
                                },
                                {
                                    "code": "VIEWPORT_OVERFLOW",
                                    "severity": "error",
                                    "element_id": "@e7",
                                    "role": "_UITouchPassthroughView",
                                    "label": "",
                                    "frame": { "x": 0.0, "y": 760.0, "w": 402.0, "h": 92.0 },
                                    "message": "overflows 393x852pt viewport",
                                    "suggestion": "Constrain view"
                                }
                            ]
                        }
                    ]
                })
            };
            let payload = serde_json::to_vec(&body_json).unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.write_all(&payload).await.unwrap();
        }
    });

    let client = MatrixProbeClient::from_tcp_port(port).with_token("test-matrix-token-123");
    let act = client
        .accessibility_act(&json!({ "op": "tap", "target_id": "reveal_btn" }))
        .await
        .unwrap();
    assert!(act.performed);
    assert_eq!(act.hit_element.id, "reveal_btn");

    let cells = client
        .capture_matrix(&default_four_cell_matrix()[..2])
        .await
        .unwrap();
    assert_eq!(cells.len(), 2);
    assert!(cells[0].findings.is_empty());
    assert_eq!(
        cells[1].findings.len(),
        1,
        "private _UITouchPassthroughView finding must be dropped: {:?}",
        cells[1].findings
    );
    assert_eq!(cells[1].findings[0].code, "TEXT_TRUNCATION");
    // SwiftUI text the probe could not measure is reported, never counted as checked.
    assert_eq!(cells[1].counts.truncation_unchecked_text_count, Some(2));
    let note = cells[1].counts.truncation_coverage_note().unwrap();
    assert!(
        note.contains("not checked for 2 element(s) showing text"),
        "{note}"
    );
    assert_eq!(cells[0].counts.truncation_unchecked_text_count, None);
    assert_eq!(cells[1].capture, MatrixCellCapture::Offscreen);
    assert_eq!(cells[1].settled, None);

    server.await.unwrap();
}

#[test]
fn private_view_findings_are_kept_only_on_request() {
    let finding = |role: &str| MatrixLayoutFinding {
        code: "HIG_TAP_TARGET_TOO_SMALL".into(),
        severity: "warning".into(),
        element_id: "@e1".into(),
        role: role.into(),
        label: String::new(),
        frame: MatrixRect::default(),
        message: String::new(),
        suggestion: String::new(),
    };
    let all = vec![
        finding("_UIButtonBarButton"),
        finding("_UITouchPassthroughView"),
        finding("SwiftUI._UIScrollEdgeEffectView"),
        finding("_TtGC7SwiftUI18_UIInteractionViewCSo26_UIScrollPocketInteraction"),
        // Sheet dimming view: frame spans past the screen on every edge.
        finding("UIDimmingView"),
        finding("UIButton"),
    ];
    let mut filtered = all.clone();
    retain_app_findings(&mut filtered, false);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].role, "UIButton");
    let mut kept = all.clone();
    retain_app_findings(&mut kept, true);
    assert_eq!(kept, all);
}

#[test]
fn duo_cells_include_standard_dark_unfolded_and_native_cells_resolve_to_window_size() {
    let ids: Vec<String> = default_duo_four_cell_matrix()
        .into_iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(
        ids,
        [
            "duo_cover_light",
            "duo_unfolded_light",
            "duo_unfolded_dark",
            "duo_unfolded_dark_ax_xxxl"
        ]
    );
    let dark = duo_matrix_cell("duo-unfolded-dark").unwrap();
    assert_eq!(
        (dark.style.as_str(), dark.dynamic_type.as_str()),
        ("dark", "large")
    );
    assert_eq!((dark.width_pt, dark.height_pt), (951, 669));
    for id in DUO_MATRIX_CELL_IDS {
        assert!(duo_matrix_cell(id).is_some(), "{id}");
    }
    assert!(duo_matrix_cell("duo_folded_blue").is_none());

    let mut native = MatrixCellSpec {
        id: "dark_standard".into(),
        label: "Dark".into(),
        style: "dark".into(),
        dynamic_type: "large".into(),
        direction: "ltr".into(),
        width_pt: 0,
        height_pt: 0,
        device_class: None,
    };
    assert!(native.uses_native_viewport());
    native.resolve_native_viewport(402.0, 874.0);
    assert_eq!((native.width_pt, native.height_pt), (402, 874));
    assert_eq!(native.label, "Dark 402x874");
    assert!(native.fits_screen(402.0, 874.0));
    assert!(!dark.fits_screen(402.0, 874.0));
}

#[test]
fn capture_plan_uses_screen_for_cells_that_fit_and_honours_policy() {
    let geometry = MatrixWindowGeometry::from_health(&json!({
        "ok": true,
        "viewport": { "width": 402.0, "height": 874.0 },
        "screen": { "width": 402.0, "height": 874.0, "scale": 3.0 }
    }))
    .unwrap();
    assert_eq!(geometry.simctl_display(), None);

    let native = MatrixCellSpec {
        id: "dark_standard".into(),
        label: "Dark".into(),
        style: "dark".into(),
        dynamic_type: "large".into(),
        direction: "ltr".into(),
        width_pt: 0,
        height_pt: 0,
        device_class: None,
    };
    let compact = MatrixCellSpec {
        id: "compact_se".into(),
        label: "Compact 375x667".into(),
        width_pt: 375,
        height_pt: 667,
        ..native.clone()
    };
    let duo = duo_matrix_cell("duo_unfolded_dark").unwrap();

    let mut cells = vec![native.clone(), compact.clone(), duo.clone()];
    let plan = plan_cell_captures(&mut cells, &geometry, MatrixCapturePolicy::Auto).unwrap();
    assert_eq!(
        plan,
        [
            MatrixCellCapture::Screen,
            MatrixCellCapture::Screen,
            MatrixCellCapture::Offscreen
        ]
    );
    assert_eq!((cells[0].width_pt, cells[0].height_pt), (402, 874));

    let mut off = vec![native.clone()];
    let plan = plan_cell_captures(&mut off, &geometry, MatrixCapturePolicy::Offscreen).unwrap();
    assert_eq!(plan, [MatrixCellCapture::Offscreen]);

    let mut strict = vec![duo];
    let err = plan_cell_captures(&mut strict, &geometry, MatrixCapturePolicy::Screen).unwrap_err();
    assert!(err.to_string().contains("does not fit"), "{err}");

    assert_eq!(
        "Screen".parse::<MatrixCapturePolicy>().unwrap(),
        MatrixCapturePolicy::Screen
    );
    assert!("raster".parse::<MatrixCapturePolicy>().is_err());

    let inner = MatrixWindowGeometry::from_health(&json!({
        "viewport": { "width": 951.0, "height": 669.0 },
        "screen": { "width": 951.0, "height": 669.0, "scale": 3.0 }
    }))
    .unwrap();
    assert_eq!(
        inner.simctl_display(),
        Some(crate::display::SimDisplayTarget::Primary1)
    );
    assert!(MatrixWindowGeometry::from_health(&json!({ "ok": true })).is_err());
}

#[test]
fn choose_compact_runtime_prefers_main_runtime_then_newest_supporting_se() {
    let raw = br#"{
      "runtimes": [
        {
          "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-17-5",
          "version": "17.5",
          "platform": "iOS",
          "isAvailable": true,
          "supportedDeviceTypes": [
            { "identifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation" }
          ]
        },
        {
          "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-26-2",
          "version": "26.2",
          "platform": "iOS",
          "isAvailable": true,
          "supportedDeviceTypes": [
            { "identifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-17" },
            { "identifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation" }
          ]
        },
        {
          "identifier": "com.apple.CoreSimulator.SimRuntime.iOS-27-3",
          "version": "27.3",
          "platform": "iOS",
          "isAvailable": true,
          "supportedDeviceTypes": [
            { "identifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-Air" }
          ]
        }
      ]
    }"#;
    let runtimes = parse_ios_runtimes_json(raw).unwrap();
    assert_eq!(runtimes.len(), 3);
    assert_eq!(
        choose_compact_runtime(
            &runtimes,
            Some("com.apple.CoreSimulator.SimRuntime.iOS-17-5")
        ),
        Some((
            "com.apple.CoreSimulator.SimRuntime.iOS-17-5".to_string(),
            "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation".to_string()
        ))
    );
    // Main runtime lacks SE -> falls back to newest runtime that supports SE (26.2).
    assert_eq!(
        choose_compact_runtime(
            &runtimes,
            Some("com.apple.CoreSimulator.SimRuntime.iOS-27-3")
        ),
        Some((
            "com.apple.CoreSimulator.SimRuntime.iOS-26-2".to_string(),
            "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation".to_string()
        ))
    );
    assert!(is_compact_device_type(
        "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation"
    ));
    assert!(!is_compact_device_type(
        "com.apple.CoreSimulator.SimDeviceType.iPhone-17"
    ));
}

#[test]
fn apply_ocr_truncation_findings_flags_swiftui_ellipsis_and_updates_unchecked_count() {
    use crate::text_ocr::{OcrLine, OcrPage, ScreenOcr, ScreenText};

    let make_record = || MatrixRawCellCapture {
        id: "dark_ax_xxxl".into(),
        label: "Dark + AX-XXXL".into(),
        width_pt: 393,
        height_pt: 852,
        style: "dark".into(),
        dynamic_type: "ax_xxxl".into(),
        direction: "ltr".into(),
        png_bytes: Vec::new(),
        counts: MatrixElementCounts {
            elements_count: 3,
            text_elements_count: 2,
            uikit_views_count: 1,
            truncation_unchecked_text_count: Some(3),
        },
        findings: Vec::new(),
        capture: MatrixCellCapture::Screen,
        settled: Some(true),
    };
    let ocr_texts = vec![
        ScreenText {
            id: "@ax1".into(),
            label: "Complimentary Express Shipping".into(),
            x: 16.0,
            y: 120.0,
            w: 200.0,
            h: 24.0,
            is_control: false,
        },
        ScreenText {
            id: "@ax2".into(),
            label: "Ready".into(),
            x: 16.0,
            y: 160.0,
            w: 100.0,
            h: 24.0,
            is_control: false,
        },
        ScreenText {
            id: "@ax3".into(),
            label: "Close icon".into(),
            x: 340.0,
            y: 44.0,
            w: 32.0,
            h: 32.0,
            is_control: true,
        },
    ];
    let page = OcrPage {
        lines: vec![
            OcrLine {
                text: "Complimentary Express…".into(),
                confidence: 0.99,
                x: 26.0,
                y: 140.0,
                w: 180.0,
                h: 20.0,
            },
            OcrLine {
                text: "Ready".into(),
                confidence: 0.99,
                x: 26.0,
                y: 180.0,
                w: 80.0,
                h: 20.0,
            },
        ],
    };

    // Window origin (10, 20) shifts lookup into screen coords while keeping finding frame in window coords.
    let mut rec = make_record();
    apply_ocr_truncation_findings(&mut rec, &ocr_texts, &ScreenOcr::Read(page), (10.0, 20.0));
    assert_eq!(rec.findings.len(), 1, "{:?}", rec.findings);
    assert_eq!(rec.findings[0].code, "TEXT_TRUNCATION");
    assert_eq!(rec.findings[0].element_id, "@ax1");
    assert_eq!(
        (rec.findings[0].frame.x, rec.findings[0].frame.y),
        (16.0, 120.0)
    );
    // All non-control texts were read by OCR; unread icon button is not counted as unchecked text.
    assert_eq!(rec.counts.truncation_unchecked_text_count, Some(0));

    // When Vision OCR is unavailable, the unchecked count stays honest.
    let mut unavail = make_record();
    apply_ocr_truncation_findings(
        &mut unavail,
        &ocr_texts,
        &ScreenOcr::Unavailable("linux stub".into()),
        (0.0, 0.0),
    );
    assert!(unavail.findings.is_empty());
    assert_eq!(unavail.counts.truncation_unchecked_text_count, Some(3));
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn matrix_probe_objc_compiles_cleanly_for_iphonesimulator() {
    let dir = tempfile::tempdir().unwrap();
    let dylib = ensure_matrix_probe_dylib_in_dir(dir.path()).unwrap();
    assert!(dylib.path.is_file());
    assert!(dylib.adhoc_signed);
    assert_eq!(
        dylib.platform,
        crate::runtime_launch::MachOBuildPlatform::IosSimulator
    );
}

#[test]
fn compact_info_comes_from_one_device_listing() {
    let doc = serde_json::json!({"devices": {
        "com.apple.CoreSimulator.SimRuntime.iOS-27-0": [
            {"udid": "AAAA0000-0000-4000-8000-000000000001", "deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-17"}
        ],
        "com.apple.CoreSimulator.SimRuntime.iOS-27-3": [
            {"udid": "1B798A1C-DABC-4E77-ADA2-682139C70732", "deviceTypeIdentifier": "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation"}
        ]
    }});
    let info = super::compact_device::compact_info_from_listing(
        &doc,
        "1B798A1C-DABC-4E77-ADA2-682139C70732",
    );
    assert_eq!(
        info.device_type,
        "com.apple.CoreSimulator.SimDeviceType.iPhone-SE-3rd-generation"
    );
    assert_eq!(
        info.runtime.as_deref(),
        Some("com.apple.CoreSimulator.SimRuntime.iOS-27-3")
    );
    assert!(!info.created);
    let gone = super::compact_device::compact_info_from_listing(&doc, "missing");
    assert_eq!((gone.device_type.as_str(), gone.runtime), ("", None));
    let empty = super::compact_device::compact_info_from_listing(&serde_json::Value::Null, "x");
    assert_eq!(empty.udid, "x");
}
