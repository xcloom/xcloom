use super::*;
use crate::tree::{format_agent_snapshot, parse_ax_json_to_snapshot};

#[test]
fn merges_ax_and_inspector_deduping_overlaps_and_exposing_custom_modal_views() {
    let ax_raw = r#"[
        {
            "type": "Application",
            "frame": {"x": 0, "y": 0, "width": 393, "height": 852},
            "children": [
                {
                    "type": "Button",
                    "AXLabel": "Sign In",
                    "frame": {"x": 16, "y": 300, "width": 361, "height": 44}
                },
                {
                    "type": "Button",
                    "AXLabel": "Allow While Using App",
                    "frame": {"x": 50, "y": 480, "width": 293, "height": 44}
                }
            ]
        }
    ]"#;
    let ax = parse_ax_json_to_snapshot("TEST-UDID", ax_raw).unwrap();
    let inspector = InspectorHierarchy {
        ok: true,
        pid: 1234,
        bundle_id: "com.example.App".into(),
        window_count: 2,
        viewport_width: 393.0,
        viewport_height: 852.0,
        views: vec![
            // Matches AX "Sign In" button and enriches its missing accessibilityIdentifier!
            InspectorViewNode {
                class_name: "UIButton".into(),
                role: "Button".into(),
                identifier: "login_btn".into(),
                label: "Sign In".into(),
                value: String::new(),
                enabled: true,
                focused: false,
                selected: false,
                interactive: true,
                has_tap_gesture: false,
                is_modal: false,
                is_web_view: false,
                x: 16.0,
                y: 300.0,
                width: 361.0,
                height: 44.0,
                depth: 2,
            },
            // Private UIKit chrome must be filtered out by default.
            InspectorViewNode {
                class_name: "_UIBarBackground".into(),
                role: "_UIBarBackground".into(),
                identifier: String::new(),
                label: "Bar".into(),
                value: String::new(),
                enabled: true,
                focused: false,
                selected: false,
                interactive: false,
                has_tap_gesture: false,
                is_modal: false,
                is_web_view: false,
                x: 0.0,
                y: 0.0,
                width: 393.0,
                height: 98.0,
                depth: 1,
            },
            // Non-AX custom tap-gesture modal card that AX missed!
            InspectorViewNode {
                class_name: "PromoSheetCard".into(),
                role: "Button".into(),
                identifier: "promo.dismiss".into(),
                label: "Dismiss Promo".into(),
                value: String::new(),
                enabled: true,
                focused: false,
                selected: false,
                interactive: true,
                has_tap_gesture: true,
                is_modal: true,
                is_web_view: false,
                x: 40.0,
                y: 620.0,
                width: 313.0,
                height: 48.0,
                depth: 3,
            },
        ],
    };

    let (merged, sources) = merge_ax_and_inspector_snapshot(
        "TEST-UDID",
        Some(ax),
        Some(&inspector),
        UiTreeFilterOptions::default(),
    );
    assert_eq!(sources, vec!["ax", "inspector"]);
    assert_eq!(merged.element_count, 3);
    assert_eq!(merged.elements[0].ref_id, "e1");
    assert_eq!(merged.elements[0].identifier, "login_btn");
    assert_eq!(merged.elements[1].label, "Allow While Using App");
    assert_eq!(merged.elements[2].ref_id, "e3");
    assert_eq!(merged.elements[2].role, "ModalButton");
    assert_eq!(merged.elements[2].identifier, "promo.dismiss");

    let rendered = format_agent_snapshot(&merged, &sources);
    assert!(
        rendered.contains("@e1 button \"Sign In\" id=\"login_btn\" (196,322)"),
        "unexpected agent snapshot:\n{rendered}"
    );
    assert!(rendered.contains("@e3 modalbutton \"Dismiss Promo\" id=\"promo.dismiss\""));
}

#[tokio::test]
async fn view_inspector_client_reads_views_and_enforces_bearer_token_over_loopback() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let expected_tok = "tok_test_1234";

    let srv = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let authed = req.contains(&format!("Authorization: Bearer {expected_tok}"));
            let (status, body) = if !authed {
                ("401 Unauthorized", r#"{"ok":false,"error":"unauthorized"}"#)
            } else {
                (
                    "200 OK",
                    r#"{"ok":true,"pid":42,"bundle_id":"com.test","window_count":1,"viewport_width":393.0,"viewport_height":852.0,"views":[{"class_name":"UIButton","role":"Button","identifier":"go","label":"Go","value":"","enabled":true,"focused":false,"selected":false,"interactive":true,"has_tap_gesture":false,"is_modal":false,"is_web_view":false,"x":10.0,"y":20.0,"width":100.0,"height":44.0,"depth":1}]}"#,
                )
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let bad_client = ViewInspectorClient::from_tcp_port(port, Some("wrong".into()));
    assert!(bad_client.fetch_views().await.is_err());

    let ok_client = ViewInspectorClient::from_tcp_port(port, Some(expected_tok.into()));
    let hier = ok_client.fetch_views().await.unwrap();
    assert_eq!(hier.views.len(), 1);
    assert_eq!(hier.views[0].identifier, "go");

    srv.await.unwrap();
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn compiles_view_inspector_dylib_for_ios_simulator_without_errors() {
    // Content-addressed by `(arch, sdk_path, frameworks, XCLOOM_VIEW_INSPECTOR_OBJC)`: any
    // edit to `inspector_objc.m` or SDK change recompiles with `-Werror` + `codesign`, while
    // unchanged runs verify the cached Mach-O slice without re-invoking clang every T0 pass.
    let compiled = ensure_view_inspector_dylib().unwrap();
    assert!(
        compiled.path.is_file(),
        "expected compiled dylib at {}",
        compiled.path.display()
    );
    crate::runtime_launch::verify_ios_simulator_dylib_file(&compiled.path).unwrap();
}

#[test]
fn parses_hot_agent_inspector_tree_with_nested_swiftui_children_and_merges_with_ax() {
    let hot_agent_payload = json!({
        "ok": true,
        "pid": 888,
        "bundle_id": "com.example.SwiftUIApp",
        "viewport": { "width": 393.0, "height": 852.0 },
        "children": [
            {
                "id": "@e1",
                "role": "UIWindow",
                "identifier": "@e1",
                "label": "",
                "frame": { "x": 0.0, "y": 0.0, "width": 393.0, "height": 852.0 },
                "children": [
                    {
                        "id": "@e2",
                        "role": "Button",
                        "swift_type": "SwiftUI.AccessibilityNode",
                        "label": "Save Changes",
                        "title": "Save Changes",
                        "identifier": "settings.save",
                        "value": "",
                        "enabled": true,
                        "interactive": true,
                        "frame": { "x": 20.0, "y": 720.0, "width": 353.0, "height": 50.0 },
                        "children": []
                    },
                    {
                        "id": "@e3",
                        "role": "Switch",
                        "swift_type": "UISwitch",
                        "label": "Dark Mode",
                        "identifier": "settings.dark_mode",
                        "value": "1",
                        "enabled": true,
                        "interactive": true,
                        "frame": { "x": 300.0, "y": 240.0, "w": 51.0, "h": 31.0 }
                    }
                ]
            }
        ]
    });

    let hier = parse_in_app_tree_json(&hot_agent_payload).unwrap();
    assert_eq!(hier.viewport_width, 393.0);
    assert_eq!(hier.viewport_height, 852.0);
    assert_eq!(hier.views.len(), 3);
    assert_eq!(
        hier.views[0].identifier, "",
        "synthetic @e1 id must not become accessibilityIdentifier"
    );
    assert_eq!(hier.views[1].identifier, "settings.save");
    assert_eq!(hier.views[1].label, "Save Changes");
    assert!(hier.views[1].interactive);
    assert_eq!(hier.views[2].width, 51.0);
    assert_eq!(hier.views[2].value, "1");

    let (snap, sources) = merge_ax_and_inspector_snapshot(
        "TEST-UDID",
        None,
        Some(&hier),
        UiTreeFilterOptions::default(),
    );
    assert_eq!(sources, vec!["inspector"]);
    assert_eq!(snap.element_count, 2);
    assert_eq!(snap.elements[0].identifier, "settings.save");
    assert_eq!(snap.elements[1].identifier, "settings.dark_mode");
    assert_eq!(snap.elements[1].value, "1");
}
