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

#[test]
fn matrix_content_size_mapping_and_grouping_cover_all_dynamic_type_cells() {
    // Spaced, hyphenated, underscored, and canonical UIKit names must all normalize identically
    // through the single Rust mapping table.
    for raw in [
        "ax_xxxl",
        "ax-xxxl",
        "xxxl",
        "accessibility-extra-extra-extra-large",
        "accessibility_extra_extra_extra_large",
        "accessibility extra extra extra large",
        "UICTContentSizeCategoryAccessibilityXXXL",
    ] {
        assert_eq!(
            matrix_dynamic_type_to_simctl_content_size(raw),
            "accessibility-extra-extra-extra-large",
            "simctl normalization failed for '{raw}'"
        );
        assert_eq!(
            matrix_dynamic_type_to_uikit_category(raw),
            "UICTContentSizeCategoryAccessibilityXXXL",
            "UIKit normalization failed for '{raw}'"
        );
    }
    for raw in [
        "extra-small",
        "extra_small",
        "extra small",
        "xs",
        "UICTContentSizeCategoryXS",
    ] {
        assert_eq!(
            matrix_dynamic_type_to_simctl_content_size(raw),
            "extra-small",
            "simctl normalization failed for '{raw}'"
        );
        assert_eq!(
            matrix_dynamic_type_to_uikit_category(raw),
            "UICTContentSizeCategoryXS",
            "UIKit normalization failed for '{raw}'"
        );
    }
    assert_eq!(matrix_dynamic_type_to_simctl_content_size("large"), "large");
    // Negative / unknown inputs fall back cleanly to `"large"` / `UICTContentSizeCategoryL`.
    for unknown in ["", "   ", "not-a-valid-size", "huge_font"] {
        assert_eq!(
            matrix_dynamic_type_to_simctl_content_size(unknown),
            "large",
            "unexpected fallback for '{unknown}'"
        );
        assert_eq!(
            matrix_dynamic_type_to_uikit_category(unknown),
            "UICTContentSizeCategoryL",
            "unexpected UIKit fallback for '{unknown}'"
        );
    }
    assert_eq!(
        simctl_content_size_to_uikit_category("accessibility-extra-extra-extra-large"),
        "UICTContentSizeCategoryAccessibilityXXXL"
    );
    assert_eq!(
        simctl_content_size_to_uikit_category("large"),
        "UICTContentSizeCategoryL"
    );
    // Wire cell JSON must carry canonical `content_size_category` so ObjC parses no aliases.
    let spaced_cell = MatrixCellSpec {
        id: "spaced".into(),
        label: "Spaced".into(),
        style: "dark".into(),
        dynamic_type: "accessibility extra extra extra large".into(),
        direction: "ltr".into(),
        width_pt: 0,
        height_pt: 0,
        device_class: None,
    };
    let wire = MatrixProbeClient::cell_payload_json(&spaced_cell);
    assert_eq!(
        wire.get("content_size_category")
            .and_then(serde_json::Value::as_str),
        Some("UICTContentSizeCategoryAccessibilityXXXL"),
        "wire cell payload must include canonical content_size_category: {wire}"
    );

    // SimContentSizeGuard must neither fabricate `"large"` nor mutate the shared simulator when
    // the prior setting could not be read (`original == None`).
    let mut unknown_guard = SimContentSizeGuard::from_parts_for_test(
        "00000000-0000-4000-8000-000000000000",
        None,
        None,
        false,
    );
    assert!(unknown_guard.original_for_test().is_none());
    assert!(
        !unknown_guard
            .set("accessibility-extra-extra-extra-large")
            .unwrap(),
        "set() must refuse to mutate simulator when original content_size is unreadable"
    );
    assert!(!unknown_guard.was_mutated_for_test());
    unknown_guard.restore().unwrap();
    assert!(unknown_guard.original_for_test().is_none());

    let cells = default_four_cell_matrix();
    // Auto / Screen group distinct content sizes while preserving original indices.
    let grouped = group_matrix_cells_by_content_size(&cells, MatrixCapturePolicy::Auto);
    assert_eq!(grouped.len(), 2);
    assert_eq!(grouped[0].0, "large");
    assert_eq!(
        grouped[0]
            .1
            .iter()
            .map(|(i, c)| (*i, c.id.as_str()))
            .collect::<Vec<_>>(),
        vec![(0, "light_standard"), (1, "compact_se"), (3, "rtl"),]
    );
    assert_eq!(grouped[1].0, "accessibility-extra-extra-extra-large");
    assert_eq!(
        grouped[1]
            .1
            .iter()
            .map(|(i, c)| (*i, c.id.as_str()))
            .collect::<Vec<_>>(),
        vec![(2, "dark_ax_xxxl")]
    );

    // Offscreen keeps all cells in a single launch group (no relaunch).
    let offscreen = group_matrix_cells_by_content_size(&cells, MatrixCapturePolicy::Offscreen);
    assert_eq!(offscreen.len(), 1);
    assert_eq!(offscreen[0].1.len(), 4);
}

/// Real T1 iOS Simulator oracle proving `AX-XXXL` scales BOTH SwiftUI (`@Environment(\.dynamicTypeSize)`,
/// `@ScaledMetric`, and `PureMetricsView` without `@Environment`) AND UIKit `UIFontMetrics`
/// (`scaledFont`, `UIFontMetrics.default.scaledValue`, `UIContentSizeCategory.didChangeNotification`,
/// and `viewDidLoad` init) cleanly in offscreen mode, hot screen sweep, and pre-launch grouped sweep.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[tokio::test]
async fn matrix_ax_xxxl_scales_swiftui_dynamic_type_and_uikit_uifontmetrics_on_real_simulator() {
    use std::process::Command;
    use std::time::{Duration, Instant};

    let tmp = tempfile::tempdir().unwrap();
    let app_dir = tmp.path().join("MetricsOracle.app");
    std::fs::create_dir_all(&app_dir).unwrap();

    let swift_src = tmp.path().join("App.swift");
    std::fs::write(
        &swift_src,
        r#"
import SwiftUI
import UIKit

final class OracleStore {
    static let shared = OracleStore()
    var dynamicTypeSize = ""
    var scaledMetric17: CGFloat = 0
    var suiDefaultInBody: CGFloat = 0
    var pureMetricsInBody: CGFloat = 0
}

struct PureMetricsView: View {
    var body: some View {
        let sz = UIFontMetrics.default.scaledValue(for: 17)
        let _ = { OracleStore.shared.pureMetricsInBody = sz }()
        Text("Pure \(Int(sz))").font(.system(size: sz))
    }
}

struct DynamicEnvView: View {
    @Environment(\.dynamicTypeSize) var dts
    @ScaledMetric(relativeTo: .body) var scaled17: CGFloat = 17
    var body: some View {
        let defVal = UIFontMetrics.default.scaledValue(for: 17)
        let _ = {
            OracleStore.shared.dynamicTypeSize = String(describing: dts)
            OracleStore.shared.scaledMetric17 = scaled17
            OracleStore.shared.suiDefaultInBody = defVal
        }()
        VStack(alignment: .leading, spacing: 4) {
            Text("Body").font(.body)
            PureMetricsView()
        }
    }
}

final class RootVC: UIViewController {
    let autoLabel = UILabel()
    let valTraitLabel = UILabel()
    let notifLabel = UILabel()
    let initOnlyLabel = UILabel()
    var notifCount = 0

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        autoLabel.font = UIFontMetrics(forTextStyle: .body).scaledFont(for: .systemFont(ofSize: 17))
        autoLabel.adjustsFontForContentSizeCategory = true
        autoLabel.text = "Auto"

        valTraitLabel.font = .systemFont(ofSize: UIFontMetrics.default.scaledValue(for: 17))
        valTraitLabel.text = "ValTrait"

        notifLabel.font = .systemFont(ofSize: UIFontMetrics.default.scaledValue(for: 17))
        notifLabel.text = "Notif"

        initOnlyLabel.font = .systemFont(ofSize: UIFontMetrics.default.scaledValue(for: 17))
        initOnlyLabel.text = "InitOnly"

        let host = UIHostingController(rootView: DynamicEnvView())
        addChild(host)
        let stack = UIStackView(arrangedSubviews: [autoLabel, valTraitLabel, notifLabel, initOnlyLabel, host.view])
        stack.axis = .vertical
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 8),
            stack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 8),
            stack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -8),
        ])
        host.didMove(toParent: self)

        registerForTraitChanges([UITraitPreferredContentSizeCategory.self]) { (self: Self, _) in
            self.valTraitLabel.font = .systemFont(ofSize: UIFontMetrics.default.scaledValue(for: 17))
            self.writeMetrics()
        }
        NotificationCenter.default.addObserver(
            forName: UIContentSizeCategory.didChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            guard let self else { return }
            self.notifCount += 1
            self.notifLabel.font = .systemFont(ofSize: UIFontMetrics.default.scaledValue(for: 17))
            self.writeMetrics()
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        writeMetrics()
    }

    func writeMetrics() {
        let doc: [String: Any] = [
            "app_category": UIApplication.shared.preferredContentSizeCategory.rawValue,
            "metrics_default_17": UIFontMetrics.default.scaledValue(for: 17),
            "metrics_body_font_17": UIFontMetrics(forTextStyle: .body).scaledFont(for: .systemFont(ofSize: 17)).pointSize,
            "uikit_auto_pt": autoLabel.font.pointSize,
            "uikit_val_trait_pt": valTraitLabel.font.pointSize,
            "uikit_notif_pt": notifLabel.font.pointSize,
            "uikit_init_only_pt": initOnlyLabel.font.pointSize,
            "notif_count": notifCount,
            "sui_dynamic_type": OracleStore.shared.dynamicTypeSize,
            "sui_scaled_metric": OracleStore.shared.scaledMetric17,
            "sui_default_in_body": OracleStore.shared.suiDefaultInBody,
            "sui_pure_metrics": OracleStore.shared.pureMetricsInBody,
        ]
        if let data = try? JSONSerialization.data(withJSONObject: doc, options: [.sortedKeys]) {
            let p = (NSTemporaryDirectory() as NSString).appendingPathComponent("oracle_metrics.json")
            try? data.write(to: URL(fileURLWithPath: p))
        }
    }
}

class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options: UIScene.ConnectionOptions) {
        guard let ws = scene as? UIWindowScene else { return }
        let w = UIWindow(windowScene: ws)
        w.rootViewController = RootVC()
        w.makeKeyAndVisible()
        window = w
    }
}

@main class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ a: UIApplication, configurationForConnecting s: UISceneSession, options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let c = UISceneConfiguration(name: "Default", sessionRole: s.role)
        c.delegateClass = SceneDelegate.self
        return c
    }
}
"#,
    )
    .unwrap();

    let bundle_id = "dev.xcloom.matrix.uifontmetrics.oracle";
    std::fs::write(
        app_dir.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>MetricsOracle</string>
  <key>CFBundleIdentifier</key><string>{bundle_id}</string>
  <key>CFBundleName</key><string>MetricsOracle</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSRequiresIPhoneOS</key><true/>
  <key>UIApplicationSceneManifest</key><dict>
    <key>UIApplicationSupportsMultipleScenes</key><false/>
    <key>UISceneConfigurations</key><dict>
      <key>UIWindowSceneSessionRoleApplication</key><array><dict>
        <key>UISceneConfigurationName</key><string>Default</string>
        <key>UISceneDelegateClassName</key><string>MetricsOracle.SceneDelegate</string>
      </dict></array>
    </dict>
  </dict>
</dict></plist>"#
        ),
    )
    .unwrap();

    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("xcrun --show-sdk-path");
    assert!(sdk_out.status.success(), "iphonesimulator SDK required");
    let sdk = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();

    let compile = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "swiftc",
            "-target",
            "arm64-apple-ios17.0-simulator",
            "-sdk",
            &sdk,
            "-module-name",
            "MetricsOracle",
            "-parse-as-library",
            "-o",
            app_dir.join("MetricsOracle").to_str().unwrap(),
            swift_src.to_str().unwrap(),
        ])
        .output()
        .expect("swiftc");
    assert!(
        compile.status.success(),
        "swiftc failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let sign = Command::new("/usr/bin/codesign")
        .args(["-s", "-", "--force", app_dir.to_str().unwrap()])
        .output()
        .expect("codesign");
    assert!(sign.status.success());

    let probe = ensure_matrix_probe_dylib_in_dir(tmp.path()).unwrap();

    // Acquire a clean Shutdown simulator (boots via sim-boot / slim queue and shuts down on Drop!).
    let sim_guard =
        crate::SimLeaseGuard::acquire_for_target(&crate::SimLeaseTarget::default(), None)
            .expect("acquiring clean iOS Simulator via SimLeaseGuard");
    let udid = sim_guard.udid().to_string();
    crate::sim_install_app(&udid, &app_dir).unwrap();

    let data_dir = crate::get_simulator_app_data_container(&udid, bundle_id).unwrap();
    let app_tmp = data_dir.join("tmp");
    std::fs::create_dir_all(&app_tmp).unwrap();
    let injected = app_tmp.join("libxcloom_matrix_probe.dylib");
    std::fs::copy(&probe.path, &injected).unwrap();
    let disc_file = app_tmp.join(MATRIX_PROBE_DISCOVERY_FILENAME);
    let metrics_file = app_tmp.join("oracle_metrics.json");

    let launch_probe = |token: &str| {
        let _ = std::fs::remove_file(&disc_file);
        let _ = std::fs::remove_file(&metrics_file);
        let out = xcloom_core::simctl_runner::SimctlCommand::launch(&udid, bundle_id)
            .env("SIMCTL_CHILD_DYLD_INSERT_LIBRARIES", &injected)
            .env("SIMCTL_CHILD_XCLOOM_MATRIX_PORT", "0")
            .env("SIMCTL_CHILD_XCLOOM_MATRIX_READY_FILE", &disc_file)
            .env("SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN", token)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "simctl launch failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    let wait_client = |token: String| {
        let disc_file = disc_file.clone();
        let metrics_file = metrics_file.clone();
        async move {
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut tick = tokio::time::interval(Duration::from_millis(80));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                if let Ok(disc) = MatrixProbeDiscovery::from_json_file(&disc_file)
                    && let Ok(ep) = disc.to_endpoint()
                {
                    let c = MatrixProbeClient::new(ep).with_token(&token);
                    if let Ok(h) = c.health().await
                        && h["has_window"].as_bool() == Some(true)
                        && metrics_file.is_file()
                    {
                        return (c, h);
                    }
                }
                assert!(Instant::now() < deadline, "timed out waiting for probe");
                tick.tick().await;
            }
        }
    };

    let read_metrics = || -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(&metrics_file).unwrap()).unwrap()
    };

    let mut content_guard = SimContentSizeGuard::new(&udid);
    content_guard.set("large").unwrap();

    // 1. Launch under `large` and verify baseline is 17pt.
    let mut app_guard = crate::SimAppRunGuard::new(udid.clone(), bundle_id.to_string());
    launch_probe("oracle-tok-1");
    let (client, health) = wait_client("oracle-tok-1".into()).await;
    assert_eq!(
        health["application_content_size_category"].as_str(),
        Some("UICTContentSizeCategoryL"),
        "{health}"
    );
    let base = read_metrics();
    assert_eq!(base["uikit_auto_pt"].as_f64(), Some(17.0), "{base}");
    assert_eq!(base["sui_dynamic_type"].as_str(), Some("large"), "{base}");

    // 2. Apply `dark_ax_xxxl` via `apply_cell` (in-process swizzle + trait override + notification)
    //    AND via `run_matrix_sweep` (real `simctl ui content_size` + restore).
    let ax_cell = MatrixCellSpec {
        id: "dark_ax_xxxl".into(),
        label: "Dark + AX-XXXL".into(),
        style: "dark".into(),
        dynamic_type: "ax_xxxl".into(),
        direction: "ltr".into(),
        width_pt: 0,
        height_pt: 0,
        device_class: None,
    };
    let mut cells = vec![ax_cell.clone()];
    let geometry = MatrixWindowGeometry::from_health(&health).unwrap();
    let plan = plan_cell_captures(&mut cells, &geometry, MatrixCapturePolicy::Screen).unwrap();
    let _ = client.apply_cell(&cells[0]).await.unwrap();
    let inproc = read_metrics();
    assert!(
        inproc["metrics_default_17"].as_f64().unwrap_or(0.0) >= 40.0,
        "in-process UIFontMetrics.default.scaledValue(for: 17) must scale in AX-XXXL: {inproc}"
    );
    assert!(
        inproc["uikit_val_trait_pt"].as_f64().unwrap_or(0.0) >= 40.0,
        "UIKit trait-change UIFontMetrics label must scale in AX-XXXL: {inproc}"
    );
    assert!(
        inproc["uikit_notif_pt"].as_f64().unwrap_or(0.0) >= 40.0,
        "UIKit notification UIFontMetrics label must scale in AX-XXXL: {inproc}"
    );
    assert!(
        inproc["uikit_auto_pt"].as_f64().unwrap_or(0.0) >= 40.0,
        "UIKit adjustsFontForContentSizeCategory label must scale in AX-XXXL: {inproc}"
    );
    assert_eq!(
        inproc["sui_dynamic_type"].as_str(),
        Some("accessibility5"),
        "{inproc}"
    );
    assert!(
        inproc["sui_scaled_metric"].as_f64().unwrap_or(0.0) >= 40.0,
        "SwiftUI @ScaledMetric must scale in AX-XXXL: {inproc}"
    );
    client.restore_window().await.unwrap();

    // Run full screen sweep and verify simulator content_size restores back to `large`.
    let sweep = run_matrix_sweep(
        &client,
        &udid,
        &cells,
        &plan,
        &geometry,
        MatrixSweepOptions {
            policy: MatrixCapturePolicy::Screen,
            settle_max_ms: 1500,
        },
    )
    .await
    .unwrap();
    assert_eq!(sweep.cells.len(), 1);
    let restored_size = Command::new("/usr/bin/xcrun")
        .args(["simctl", "ui", &udid, "content_size"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&restored_size.stdout).trim(),
        "large",
        "run_matrix_sweep must restore simulator content_size"
    );
    app_guard.finish();

    // 3. Pre-launch grouped content_size (`xcloom matrix` path): even views that read
    //    `UIFontMetrics.default.scaledValue` only in `viewDidLoad` or in SwiftUI `body`
    //    WITHOUT `@Environment(\.dynamicTypeSize)` scale to AX-XXXL!
    content_guard
        .set("accessibility-extra-extra-extra-large")
        .unwrap();
    let mut app_guard2 = crate::SimAppRunGuard::new(udid.clone(), bundle_id.to_string());
    launch_probe("oracle-tok-2");
    let (_client2, health2) = wait_client("oracle-tok-2".into()).await;
    assert_eq!(
        health2["application_content_size_category"].as_str(),
        Some("UICTContentSizeCategoryAccessibilityXXXL"),
        "{health2}"
    );
    let prelaunch = read_metrics();
    assert!(
        prelaunch["uikit_init_only_pt"].as_f64().unwrap_or(0.0) >= 40.0,
        "viewDidLoad-only UIFontMetrics label must scale under grouped AX-XXXL launch: {prelaunch}"
    );
    assert!(
        prelaunch["sui_pure_metrics"].as_f64().unwrap_or(0.0) >= 40.0,
        "SwiftUI PureMetricsView (no @Environment) must scale under grouped AX-XXXL launch: {prelaunch}"
    );
    assert!(
        prelaunch["uikit_auto_pt"].as_f64().unwrap_or(0.0) >= 40.0,
        "UIKit auto-scaling label must scale: {prelaunch}"
    );
    assert_eq!(
        prelaunch["sui_dynamic_type"].as_str(),
        Some("accessibility5"),
        "{prelaunch}"
    );
    app_guard2.finish();
    content_guard.restore().unwrap();
    sim_guard.release().unwrap();
}
