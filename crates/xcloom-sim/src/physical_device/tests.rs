#![allow(clippy::chunks_exact_to_as_chunks)]

use super::*;
use crate::png_diff::{decode_png_rgba, encode_png_rgba, RgbaImage};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread;
use tempfile::TempDir;

/// Answers one HTTP request per canned `(status line, JSON body)` reply, one connection each.
fn serve_canned_replies(
    replies: Vec<(&'static str, &'static str)>,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for (status, body) in replies {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut cl = 0usize;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    cl = v.trim().parse().unwrap_or(0);
                }
            }
            let mut req_body = vec![0u8; cl];
            reader.read_exact(&mut req_body).unwrap();
            let hdr = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(hdr.as_bytes()).unwrap();
            stream.write_all(body.as_bytes()).unwrap();
        }
    });
    (port, handle)
}

fn tap_at(x: f64, y: f64) -> DeviceActRequest {
    DeviceActRequest {
        op: "tap".into(),
        target: None,
        x: Some(x),
        y: Some(y),
        to_x: None,
        to_y: None,
        duration_secs: None,
        text: None,
        button: None,
        return_tree: false,
        include_screenshot: false,
    }
}

#[test]
fn act_reply_without_ok_field_is_an_error_not_success() {
    let (port, server) = serve_canned_replies(vec![("200 OK", r#"{"detail":"executed tap"}"#)]);
    let err = DeviceRunnerClient::localhost(port)
        .act(&tap_at(10.0, 20.0))
        .unwrap_err()
        .to_string();
    assert!(err.contains("`ok`"), "{err}");
    server.join().unwrap();
}

#[test]
fn act_rejected_by_runner_is_an_error_not_a_wda_fallback() {
    let (port, server) = serve_canned_replies(vec![(
        "404 Not Found",
        r#"{"ok":false,"error":"target_not_found","target":"@e9"}"#,
    )]);
    let mut req = tap_at(0.0, 0.0);
    req.target = Some("@e9".into());
    let err = DeviceRunnerClient::localhost(port)
        .act(&req)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("target_not_found") && err.contains("@e9"),
        "{err}"
    );
    server.join().unwrap();

    let (port, server) = serve_canned_replies(vec![(
        "200 OK",
        r#"{"ok":false,"error":"selector_unresolved","detail":"tap needs x,y"}"#,
    )]);
    let err = DeviceRunnerClient::localhost(port)
        .act(&tap_at(1.0, 2.0))
        .unwrap_err()
        .to_string();
    assert!(err.contains("tap needs x,y"), "{err}");
    server.join().unwrap();
}

#[test]
fn wda_fallback_swipe_without_coordinates_fails_instead_of_using_defaults() {
    let (port, server) =
        serve_canned_replies(vec![("404 Not Found", r#"{"error":"unknown_endpoint"}"#)]);
    let mut req = tap_at(0.0, 0.0);
    req.op = "swipe".into();
    req.x = None;
    req.y = None;
    let err = DeviceRunnerClient::localhost(port)
        .act(&req)
        .unwrap_err()
        .to_string();
    assert!(err.contains("swipe requires"), "{err}");
    server.join().unwrap();
}

#[test]
fn reload_and_status_replies_missing_fields_are_not_success() {
    let (port, server) = serve_canned_replies(vec![("200 OK", r#"{"generation":4}"#)]);
    let mut fake_macho = vec![0u8; 64];
    fake_macho[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    let err = DeviceRunnerClient::localhost(port)
        .push_and_reload_dylib(4, &fake_macho)
        .unwrap_err()
        .to_string();
    assert!(err.contains("`ok`"), "{err}");
    server.join().unwrap();

    let (port, server) =
        serve_canned_replies(vec![("200 OK", r#"{"value":{"os":{"name":"iOS"}}}"#)]);
    let status = DeviceRunnerClient::localhost(port).status().unwrap();
    assert!(
        !status.ready,
        "a runner that does not report ready is not ready"
    );
    server.join().unwrap();
}

#[test]
fn device_act_response_require_ok_reports_failed_focus_tap() {
    let resp = DeviceActResponse {
        ok: false,
        op: "tap".into(),
        detail: "target_not_found".into(),
        roundtrip_ms: 1.0,
        layout_ms: None,
        phys_footprint_bytes: None,
        fps: None,
        used_pipelined_endpoint: true,
        tree: None,
        compact_tree: None,
        screenshot_png_base64: None,
        is_wireframe_fallback: false,
    };
    let err = resp
        .require_ok("focusing the text field")
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("focusing the text field") && err.contains("target_not_found"),
        "{err}"
    );
}

#[test]
fn parses_devicectl_json_and_excludes_simulated_devices() {
    let sample = r#"{
        "result": {
            "devices": [
                {
                    "identifier": "SIM-CORE-ID",
                    "properties": {
                        "hardware": {"reality": "simulated", "udid": "SIM-UDID-1", "marketingName": "iPhone 17 Pro"},
                        "state": {"name": "Simulated Phone"}
                    }
                },
                {
                    "identifier": "CD-99887766",
                    "properties": {
                        "hardware": {"reality": "physical", "udid": "00008140-0011223344556677", "marketingName": "iPhone 17 Pro Max"},
                        "software": {"osVersionNumber": "26.1"},
                        "connection": {"transportType": "wired", "pairingState": "paired"},
                        "state": {"name": "Test Lab iPhone"}
                    }
                }
            ]
        }
    }"#;
    let list = parse_devicectl_devices_json(sample).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].udid, "00008140-0011223344556677");
    assert_eq!(list[0].coredevice_id, "CD-99887766");
    assert_eq!(list[0].name, "Test Lab iPhone");
    assert_eq!(list[0].model, "iPhone 17 Pro Max");
    assert_eq!(list[0].os_version, "26.1");
    assert_eq!(list[0].transport, "wired");
    assert_eq!(list[0].pairing_state, "paired");
}

#[test]
fn resolves_device_process_pids_by_bundle_id() {
    let apps = r#"{
        "result": {
            "apps": [
                {
                    "bundleIdentifier": "com.acme.DemoApp",
                    "name": "DemoApp",
                    "url": "file:///private/var/containers/Bundle/Application/UUID-1/DemoApp.app/"
                }
            ]
        }
    }"#;
    let procs = r#"{
        "result": {
            "runningProcesses": [
                {"processIdentifier": 101, "executable": "file:///sbin/launchd"},
                {"processIdentifier": 4821, "executable": "file:///private/var/containers/Bundle/Application/UUID-1/DemoApp.app/DemoApp"}
            ]
        }
    }"#;
    let pids = find_matching_device_pids(procs, Some(apps), "com.acme.DemoApp");
    assert_eq!(pids, vec![4821]);
}

#[test]
fn device_runner_keep_alive_pipelined_act_and_secure_wireframe_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        // Accept ONE TCP connection and serve 3 HTTP/1.1 keep-alive requests on that single socket!
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());

        for _ in 0..3 {
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap() == 0 {
                break;
            }
            let path = req_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_string();
            let mut content_len = 0usize;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            if content_len > 0 {
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
            }

            let (code, resp_json) = if path == "/xcloom/act" {
                (
                    200,
                    json!({
                        "ok": true,
                        "detail": "tapped Sign In",
                        "layout_ms": 9.4,
                        "phys_footprint_bytes": 48_234_496u64,
                        "fps": 60.0,
                        "tree": {
                            "type": "Application",
                            "frame": {"x": 0, "y": 0, "width": 393, "height": 852},
                            "children": [
                                {
                                    "type": "SecureTextField",
                                    "identifier": "auth.passcode",
                                    "label": "Passcode",
                                    "focused": true,
                                    "frame": {"x": 24, "y": 280, "width": 345, "height": 48}
                                }
                            ]
                        }
                    }),
                )
            } else if path == "/screenshot" {
                // Simulate iOS blocking screenshot on SecureTextField / Apple Pay sheet!
                (
                    500,
                    json!({"value": {"message": "Cannot take a screenshot on secure screen"}}),
                )
            } else {
                (
                    200,
                    json!({
                        "value": {
                            "type": "Application",
                            "rect": {"x": 0, "y": 0, "width": 393, "height": 852},
                            "children": [
                                {
                                    "type": "SecureTextField",
                                    "identifier": "auth.passcode",
                                    "label": "Passcode",
                                    "isFocused": true,
                                    "rect": {"x": 24, "y": 280, "width": 345, "height": 48}
                                }
                            ]
                        }
                    }),
                )
            };

            let bytes = serde_json::to_vec(&resp_json).unwrap();
            let hdr = format!(
                "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
                bytes.len()
            );
            stream.write_all(hdr.as_bytes()).unwrap();
            stream.write_all(&bytes).unwrap();
            stream.flush().unwrap();
        }
    });

    let client = DeviceRunnerClient::localhost(port);
    let act_res = client
        .act(&DeviceActRequest {
            op: "tap".into(),
            target: None,
            x: Some(196.0),
            y: Some(420.0),
            to_x: None,
            to_y: None,
            duration_secs: None,
            text: None,
            button: None,
            return_tree: true,
            include_screenshot: false,
        })
        .unwrap();

    assert!(act_res.ok);
    assert!(act_res.used_pipelined_endpoint);
    // One pipelined request is the property under test. Its latency against a loopback mock
    // says nothing about a real device and depends on machine load, so it is not asserted.
    assert!(act_res.roundtrip_ms >= 0.0);
    assert_eq!(act_res.phys_footprint_bytes, Some(48_234_496));
    assert_eq!(act_res.tree.as_ref().unwrap().element_count, 1);

    // Next call (`screenshot`) reuses the SAME keep-alive socket, hits HTTP 500 secure block,
    // and automatically falls back to `/source` + pure-Rust wireframe PNG!
    let shot = client.screenshot().unwrap();
    assert!(shot.is_wireframe_fallback);
    assert!(shot
        .fallback_reason
        .as_deref()
        .unwrap_or("")
        .contains("500"));
    let decoded = decode_png_rgba(&shot.png_bytes).unwrap();
    assert_eq!(decoded.width, 393);
    assert_eq!(decoded.height, 852);
    assert_eq!(client.connection_reuse_count(), 2);

    server.join().unwrap();
}

#[test]
fn exports_self_contained_xctest_runner_project() {
    let tmp = TempDir::new().unwrap();
    let exported = export_xctest_runner_project(tmp.path(), "dev.xcloom", "ABCDE12345").unwrap();
    assert!(exported.xcodeproj_path.is_file());
    assert!(exported.runner_swift_path.is_file());
    let swift = fs::read_to_string(&exported.runner_swift_path).unwrap();
    assert!(swift.contains("/xcloom/act"));
    // The out-of-process runner cannot measure the app's memory, frame rate or settle time.
    for field in ["phys_footprint", "settled_ms", "layout_ms", "\"fps\""] {
        assert!(!swift.contains(field), "runner still reports `{field}`");
    }
    assert!(swift.contains("tryParseHttpRequest"));
}

#[test]
fn the_in_app_agent_reports_layout_time_not_a_settle_time() {
    // The agent does no settle detection, so it must not call its timing a settle time.
    let agent = crate::device_agent_sources::XCLOOM_DEVICE_APP_HOT_AGENT_SWIFT;
    assert!(agent.contains("\"layout_ms\": layoutMs"));
    assert!(!agent.contains("\"settled_ms\""));
}

#[test]
fn device_runner_coalesces_write_and_reassembles_fragmented_tcp_segments() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_nodelay(true);

        // Single read() on localhost must receive BOTH headers and JSON body together (coalesced write!)
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let raw = std::str::from_utf8(&buf[..n]).unwrap();
        let (hdr_part, body_part) = raw.split_once("\r\n\r\n").expect("missing header sep");
        assert!(hdr_part.contains("POST /xcloom/act HTTP/1.1"));
        let body_val: Value =
            serde_json::from_str(body_part).expect("expected complete JSON body in single write");
        assert_eq!(body_val["op"].as_str(), Some("tap"));
        assert_eq!(body_val["x"].as_f64(), Some(128.0));

        // Reply in tiny 5-byte fragmented TCP segments to verify client stream reassembly!
        let resp_body = br#"{"ok":true,"detail":"split-ok","layout_ms":4.2}"#;
        let resp_pkt = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{}",
            resp_body.len(),
            std::str::from_utf8(resp_body).unwrap()
        );
        for chunk in resp_pkt.as_bytes().chunks(5) {
            stream.write_all(chunk).unwrap();
            stream.flush().unwrap();
        }
    });

    let client = DeviceRunnerClient::localhost(port);
    let res = client
        .act(&DeviceActRequest {
            op: "tap".into(),
            target: None,
            x: Some(128.0),
            y: Some(256.0),
            to_x: None,
            to_y: None,
            duration_secs: None,
            text: None,
            button: None,
            return_tree: false,
            include_screenshot: false,
        })
        .unwrap();
    assert!(res.ok);
    assert_eq!(res.detail, "split-ok");
    server.join().unwrap();
}

#[test]
fn act_include_screenshot_keeps_real_png_and_replaces_masked_black_with_wireframe() {
    // Build 1 real colorful PNG and 1 all-black iOS secure-masked PNG
    let mut real_img = RgbaImage {
        width: 32,
        height: 32,
        pixels: vec![0u8; 32 * 32 * 4],
    };
    for px in real_img.pixels.chunks_exact_mut(4) {
        px.copy_from_slice(&[64, 140, 250, 255]);
    }
    let real_b64 =
        base64::engine::general_purpose::STANDARD.encode(encode_png_rgba(&real_img).unwrap());

    let mut black_img = RgbaImage {
        width: 32,
        height: 32,
        pixels: vec![0u8; 32 * 32 * 4],
    };
    for px in black_img.pixels.chunks_exact_mut(4) {
        px.copy_from_slice(&[0, 0, 0, 255]);
    }
    let black_b64 =
        base64::engine::general_purpose::STANDARD.encode(encode_png_rgba(&black_img).unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());

        for call_idx in 0..2 {
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let mut cl = 0usize;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    cl = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; cl];
            reader.read_exact(&mut body).unwrap();
            let req_v: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(req_v["includeScreenshot"].as_bool(), Some(true));

            let shot = if call_idx == 0 { &real_b64 } else { &black_b64 };
            let resp = json!({
                "ok": true,
                "detail": "ok",
                "layout_ms": 6.1,
                "screenshot_png_base64": shot,
                "tree": {
                    "type": "Application",
                    "frame": {"x": 0, "y": 0, "width": 393, "height": 852},
                    "children": [
                        {
                            "type": "SecureTextField",
                            "label": "Apple Pay PIN",
                            "focused": true,
                            "frame": {"x": 20, "y": 240, "width": 353, "height": 48}
                        }
                    ]
                }
            });
            let bytes = serde_json::to_vec(&resp).unwrap();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
                bytes.len()
            );
            stream.write_all(hdr.as_bytes()).unwrap();
            stream.write_all(&bytes).unwrap();
            stream.flush().unwrap();
        }
    });

    let client = DeviceRunnerClient::localhost(port);
    // Call 1: real non-black PNG from /xcloom/act -> kept verbatim, is_wireframe_fallback == false!
    let r1 = client
        .act(&DeviceActRequest {
            op: "tap".into(),
            target: None,
            x: Some(100.0),
            y: Some(100.0),
            to_x: None,
            to_y: None,
            duration_secs: None,
            text: None,
            button: None,
            return_tree: true,
            include_screenshot: true,
        })
        .unwrap();
    assert!(!r1.is_wireframe_fallback);
    let p1 = decode_png_rgba(
        &base64::engine::general_purpose::STANDARD
            .decode(r1.screenshot_png_base64.unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!((p1.width, p1.height), (32, 32));

    // Call 2: masked all-black PNG from /xcloom/act -> replaced with 393x852 wireframe PNG!
    let r2 = client
        .act(&DeviceActRequest {
            op: "tap".into(),
            target: None,
            x: Some(100.0),
            y: Some(260.0),
            to_x: None,
            to_y: None,
            duration_secs: None,
            text: None,
            button: None,
            return_tree: true,
            include_screenshot: true,
        })
        .unwrap();
    assert!(r2.is_wireframe_fallback);
    let p2 = decode_png_rgba(
        &base64::engine::general_purpose::STANDARD
            .decode(r2.screenshot_png_base64.unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!((p2.width, p2.height), (393, 852));

    server.join().unwrap();
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn cached_p256_signing_material() -> &'static xcloom_sign::SigningMaterial {
    static MAT: OnceLock<xcloom_sign::SigningMaterial> = OnceLock::new();
    MAT.get_or_init(|| {
        let key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
        let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_der(
            &key,
            "Apple Development: XCLoom HotPatch Test",
            "US",
        )
        .expect("building P-256 self-signed cert");
        xcloom_sign::SigningMaterial::from_der_and_key(vec![cert], key)
            .expect("building P-256 SigningMaterial")
    })
}

fn cached_rsa2048_signing_material() -> &'static xcloom_sign::SigningMaterial {
    static MAT: OnceLock<xcloom_sign::SigningMaterial> = OnceLock::new();
    MAT.get_or_init(|| {
        let key = xcloom_sign::der_cms::CodeSignPrivateKey::test_fixture_rsa_2048(0);
        let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_der(
            &key,
            "Apple Development: XCLoom RSA HotPatch Test",
            "US",
        )
        .expect("building RSA-2048 self-signed cert");
        xcloom_sign::SigningMaterial::from_der_and_key(vec![cert], key)
            .expect("building RSA-2048 SigningMaterial")
    })
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
struct CachedIosHotPatchFixture {
    _tmp: TempDir,
    patch: SignedDeviceHotPatch,
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn cached_ios_hot_patch() -> &'static CachedIosHotPatchFixture {
    static ORACLE: OnceLock<CachedIosHotPatchFixture> = OnceLock::new();
    ORACLE.get_or_init(|| {
        let tmp = TempDir::new().unwrap();
        let swift_src = tmp.path().join("CheckoutHotPatch.swift");
        fs::write(
            &swift_src,
            r#"public struct PatchedCheckoutQuote {
public let subtotalCents: Int
public init(qty: Int) {
    self.subtotalCents = qty * 1299
}
}

public func patchedSubtotalCents(_ qty: Int) -> Int {
return PatchedCheckoutQuote(qty: qty).subtotalCents
}
"#,
        )
        .unwrap();

        let mut opts = DeviceHotPatchOptions::new(&swift_src, "ShopHotModule", "TEAM99ABCD", 1);
        opts.min_ios_version = "17.0".to_string();
        opts.out_dir = Some(tmp.path().to_path_buf());
        let patch =
            compile_and_sign_device_hot_patch(&opts, cached_p256_signing_material()).unwrap();
        CachedIosHotPatchFixture { _tmp: tmp, patch }
    })
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn compile_and_sign_ios_device_hot_patch_passes_apple_codesign_and_otool_oracles() {
    let fix = cached_ios_hot_patch();
    assert_eq!(fix.patch.generation, 1);
    assert!(fix.patch.dylib_path.ends_with("patch_1.dylib"));
    assert!(fix.patch.compile_ms > 0.0);
    // Signing time is reported, not asserted: it depends on machine load. The benchmark is
    // scripts/bench/bench-sign.sh.
    assert!(fix.patch.sign_ms >= 0.0);

    // 1. Apple `/usr/bin/codesign --verify -vvvv` oracle!
    let cs_verify = Command::new("/usr/bin/codesign")
        .args(["--verify", "-vvvv"])
        .arg(&fix.patch.dylib_path)
        .output()
        .expect("running /usr/bin/codesign --verify");
    assert!(
        cs_verify.status.success(),
        "codesign --verify failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cs_verify.stdout),
        String::from_utf8_lossy(&cs_verify.stderr)
    );

    // Verify AMFI TeamIdentifier is embedded in CodeDirectory (`codesign -dvvv`)!
    let cs_disp = Command::new("/usr/bin/codesign")
        .args(["-dvvv"])
        .arg(&fix.patch.dylib_path)
        .output()
        .expect("running /usr/bin/codesign -dvvv");
    let cs_info = format!(
        "{}\n{}",
        String::from_utf8_lossy(&cs_disp.stdout),
        String::from_utf8_lossy(&cs_disp.stderr)
    );
    assert!(
        cs_info.contains("TeamIdentifier=TEAM99ABCD"),
        "expected TeamIdentifier=TEAM99ABCD in codesign -dvvv:\n{cs_info}"
    );

    // 2. Apple `/usr/bin/otool -hv` oracle (`ARM64` + `DYLIB`)!
    let otool = Command::new("/usr/bin/otool")
        .arg("-hv")
        .arg(&fix.patch.dylib_path)
        .output()
        .expect("running /usr/bin/otool -hv");
    assert!(otool.status.success());
    let otool_txt = String::from_utf8_lossy(&otool.stdout);
    assert!(
        otool_txt.contains("ARM64") && otool_txt.contains("DYLIB"),
        "unexpected otool -hv output:\n{otool_txt}"
    );

    // 3. Verify `LC_BUILD_VERSION` (`ios` minos `17.0`) and C Mach-O rebind constructor symbols!
    let bvs = xcloom_core::macho::parse_macho_build_versions(&fix.patch.dylib_bytes).unwrap();
    assert_eq!(bvs.len(), 1);
    assert_eq!(bvs[0].platform_name(), "ios");
    assert_eq!(bvs[0].minos, "17.0");

    let raw_ascii = String::from_utf8_lossy(&fix.patch.dylib_bytes);
    assert!(raw_ascii.contains("xcloom_last_rebound_swift_count"));
    assert!(raw_ascii.contains("xcloom_last_rebound_objc_count"));
    assert!(raw_ascii.contains("patchedSubtotalCents"));
    assert!(raw_ascii.contains("PatchedCheckoutQuote"));
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn rsa2048_signing_and_keep_alive_push_reload_dylib_roundtrip_reuses_the_connection() {
    let fix = cached_ios_hot_patch();
    let tmp = TempDir::new().unwrap();
    let rsa_dylib_path = tmp.path().join("patch_2.dylib");
    fs::write(&rsa_dylib_path, &fix.patch.dylib_bytes).unwrap();

    // Re-sign the iOS arm64 dylib in-memory with cached RSA-2048 key and verify via `/usr/bin/codesign`!
    xcloom_sign::sign_single_item_pure(
        &rsa_dylib_path,
        "TEAM88RSA0",
        None,
        cached_rsa2048_signing_material(),
    )
    .unwrap();
    let cs_out = Command::new("/usr/bin/codesign")
        .args(["--verify", "-vvvv"])
        .arg(&rsa_dylib_path)
        .output()
        .unwrap();
    assert!(
        cs_out.status.success(),
        "RSA-2048 signed dylib failed codesign --verify: {}",
        String::from_utf8_lossy(&cs_out.stderr)
    );
    let rsa_bytes = fs::read(&rsa_dylib_path).unwrap();

    // Stream TWO consecutive signed `.dylib` reloads over ONE Keep-Alive TCP socket (`< 25ms` each)!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_tmp = TempDir::new().unwrap();
    let server_dir = server_tmp.path().to_path_buf();
    let expected_len_1 = fix.patch.dylib_bytes.len();
    let expected_len_2 = rsa_bytes.len();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_nodelay(true);
        let mut reader = BufReader::new(stream.try_clone().unwrap());

        for expected_gen in [1u64, 2u64] {
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            assert!(
                req_line.starts_with(&format!("POST /reload_dylib?gen={expected_gen} HTTP/1.1")),
                "unexpected req_line: {req_line}"
            );
            let mut cl = 0usize;
            let mut ctype = String::new();
            let mut gen_hdr = String::new();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    if kl == "content-length" {
                        cl = v.trim().parse().unwrap();
                    } else if kl == "content-type" {
                        ctype = v.trim().to_string();
                    } else if kl == "x-xcloom-generation" {
                        gen_hdr = v.trim().to_string();
                    }
                }
            }
            assert_eq!(ctype, "application/octet-stream");
            assert_eq!(gen_hdr, expected_gen.to_string());
            let expected_len = if expected_gen == 1 {
                expected_len_1
            } else {
                expected_len_2
            };
            assert_eq!(cl, expected_len);

            let mut raw_dylib = vec![0u8; cl];
            reader.read_exact(&mut raw_dylib).unwrap();
            let staged = server_dir.join(format!("patch_{expected_gen}.dylib"));
            fs::write(&staged, &raw_dylib).unwrap();

            let resp = json!({
                "ok": true,
                "generation": expected_gen,
                "loaded_path": staged.display().to_string(),
                "dlopen_ms": 1.8,
                "rebound_swift": 2,
                "rebound_objc": 1,
                "detail": format!("reloaded patch_{expected_gen}.dylib")
            });
            let body = serde_json::to_vec(&resp).unwrap();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(hdr.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
            stream.flush().unwrap();
        }
    });

    let client = DeviceRunnerClient::localhost(port);
    let wall = std::time::Instant::now();
    let r1 = client
        .push_and_reload_dylib(1, &fix.patch.dylib_bytes)
        .unwrap();
    let wall_ms = wall.elapsed().as_secs_f64() * 1000.0;
    assert!(r1.ok);
    assert_eq!(r1.generation, 1);
    assert_eq!(r1.rebound_swift, 2);
    assert_eq!(r1.rebound_objc, 1);
    // Against a loopback mock the latency is no device measurement, so no budget is asserted;
    // it must be measured, though: positive and within the call's own wall time.
    assert!(
        r1.push_reload_ms > 0.0 && r1.push_reload_ms <= wall_ms,
        "push_reload_ms {} outside (0, {wall_ms}]",
        r1.push_reload_ms
    );

    let r2 = client.push_and_reload_dylib(2, &rsa_bytes).unwrap();
    assert!(r2.ok);
    assert_eq!(r2.generation, 2);
    assert!(r2.loaded_path.ends_with("patch_2.dylib"));
    // The second push must reuse the keep-alive connection; that is what makes it cheap.
    assert_eq!(client.connection_reuse_count(), 1);

    server.join().unwrap();
}

#[test]
fn push_and_reload_dylib_rejects_invalid_payloads_and_surfaces_dlopen_errors() {
    let client = DeviceRunnerClient::localhost(9);
    assert!(client.push_and_reload_dylib(1, &[]).is_err());
    assert!(client
        .push_and_reload_dylib(
            1,
            &[
                0x7f, b'E', b'L', b'F', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0
            ]
        )
        .is_err());

    // Simulate AMFI / `dlopen` rejection returning HTTP 500 JSON error
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let mut cl = 0usize;
        loop {
            let mut h = String::new();
            reader.read_line(&mut h).unwrap();
            if h == "\r\n" || h.is_empty() {
                break;
            }
            if let Some((k, v)) = h.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                cl = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; cl];
        reader.read_exact(&mut body).unwrap();
        let err_json =
            br#"{"ok":false,"generation":3,"error":"code signature invalid (team ID mismatch)"}"#;
        let hdr = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            err_json.len()
        );
        stream.write_all(hdr.as_bytes()).unwrap();
        stream.write_all(err_json).unwrap();
    });

    let mut fake_macho = vec![0u8; 64];
    fake_macho[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    let err = DeviceRunnerClient::localhost(port)
        .push_and_reload_dylib(3, &fake_macho)
        .unwrap_err()
        .to_string();
    assert!(err.contains("team ID mismatch"), "got err: {err}");
    server.join().unwrap();
}

#[test]
fn hot_patch_options_and_host_flags_validate_inputs_without_spawning_compiler() {
    let flags = device_hot_reload_host_flags();
    assert!(flags.contains(&"-enable-implicit-dynamic".to_string()));
    assert!(flags.contains(&"-enable-private-imports".to_string()));

    let mat = cached_rsa2048_signing_material();
    let tmp = TempDir::new().unwrap();
    let missing = DeviceHotPatchOptions::new(tmp.path().join("Missing.swift"), "Mod", "TEAM1", 1);
    assert!(compile_and_sign_device_hot_patch(&missing, mat).is_err());

    let valid_swift = tmp.path().join("Patch.swift");
    fs::write(&valid_swift, "public let x = 1\n").unwrap();

    let bad_mod = DeviceHotPatchOptions::new(&valid_swift, "bad-mod!", "TEAM1", 1);
    assert!(compile_and_sign_device_hot_patch(&bad_mod, mat).is_err());

    let bad_team = DeviceHotPatchOptions::new(&valid_swift, "GoodMod", "BAD TEAM!", 1);
    assert!(compile_and_sign_device_hot_patch(&bad_team, mat).is_err());

    let mut bad_os = DeviceHotPatchOptions::new(&valid_swift, "GoodMod", "TEAM1", 1);
    bad_os.min_ios_version = "17.0-beta".into();
    assert!(compile_and_sign_device_hot_patch(&bad_os, mat).is_err());
}

#[cfg(feature = "oracle-tests")]
#[test]
fn exported_runner_and_target_app_hot_agent_enforce_process_boundary_and_http_hardening() {
    let tmp = TempDir::new().unwrap();
    let exported = export_xctest_runner_project(tmp.path(), "dev.xcloom", "TEAM99ABCD").unwrap();
    let runner_swift = fs::read_to_string(&exported.runner_swift_path).unwrap();
    let hot_agent_path = tmp
        .path()
        .join("XCLoomDeviceRunnerHost")
        .join("XCLoomDeviceAppHotAgent.swift");
    let hot_agent_swift = fs::read_to_string(&hot_agent_path).unwrap();

    // 1. Out-of-process XCTest UI runner MUST NOT call dlopen or fake 60 FPS!
    assert!(!runner_swift.contains("dlopen("));
    // The runner cannot measure the app's frame rate, so it reports no `fps` at all.
    assert!(!runner_swift.contains("\"fps\""));
    assert!(runner_swift.contains("reload_dylib_requires_target_app_hot_agent"));
    assert!(runner_swift.contains("409"));

    // 2. Both HTTP servers bind 127.0.0.1 by default, require X-XCLoom-Token for non-loopback/configured auth,
    //    and check UInt64 Content-Length <= 32 MiB with 413 BEFORE reading body + addingReportingOverflow!
    for src in [&runner_swift, &hot_agent_swift] {
        assert!(src.contains("requiredLocalEndpoint"));
        assert!(src.contains("\"127.0.0.1\""));
        assert!(src.contains("x-xcloom-token"));
        assert!(src.contains("401"));
        assert!(src.contains("UInt64(v)"));
        assert!(src.contains("413"));
        assert!(src.contains("payload_too_large"));
        assert!(src.contains("addingReportingOverflow"));
    }

    // 3. Embeddable target-app XCLoomHotAgent stages unique patch_<gen>_<uuid>.dylib, unlinks prior patches,
    //    executes dlopen(..., RTLD_NOW) on main thread, and measures real CADisplayLink FPS!
    assert!(hot_agent_swift.contains("patch_\\(gen)_\\(UUID().uuidString).dylib"));
    assert!(hot_agent_swift.contains("removeItem(atPath:"));
    assert!(hot_agent_swift.contains("dlopen(stagePath, RTLD_NOW)"));
    assert!(hot_agent_swift.contains("Thread.isMainThread"));
    assert!(hot_agent_swift.contains("xcloom_last_rebound_swift_count"));
    assert!(hot_agent_swift.contains("xcloom_last_rebound_objc_count"));
    assert!(hot_agent_swift.contains("CADisplayLink"));

    // 4. Outbound E2EE mode invariants: #if DEBUG + CryptoKit/Compression guards, XCLoomChunks cache,
    //    COMPRESSION_ZLIB raw deflate, XCLoomHotReloadNotification, and zero-NWListener XCLOOM_LAN_DISABLE!
    assert!(hot_agent_swift.starts_with("#if DEBUG\n"));
    assert!(hot_agent_swift.trim_end().ends_with("#endif"));
    assert!(hot_agent_swift.contains("#if canImport(CryptoKit) && canImport(Compression)"));
    assert!(hot_agent_swift.contains("XCLOOM_TUNNEL_URL"));
    assert!(hot_agent_swift.contains("XCLOOM_ROOM_ID"));
    assert!(hot_agent_swift.contains("XCLOOM_ROOM_TOKEN"));
    assert!(hot_agent_swift.contains("XCLOOM_PAIR_SECRET"));
    assert!(hot_agent_swift.contains("XCLOOM_LAN_DISABLE"));
    assert!(hot_agent_swift.contains("XCLoomChunks"));
    assert!(hot_agent_swift.contains("COMPRESSION_ZLIB"));
    assert!(hot_agent_swift.contains("XCLoomHotReloadNotification"));

    // 5. Fast real Apple Swift typecheck against iPhoneOS SDK (-D DEBUG) AND Release App Store 2.5.2 zero-marker gate!
    #[cfg(target_os = "macos")]
    {
        let parse_out = Command::new("/usr/bin/swiftc")
            .args(["-frontend", "-parse", "-D", "DEBUG"])
            .arg(&exported.runner_swift_path)
            .arg(&hot_agent_path)
            .output()
            .expect("invoking swiftc -frontend -parse");
        assert!(
            parse_out.status.success(),
            "swiftc -frontend -parse failed:\n{}",
            String::from_utf8_lossy(&parse_out.stderr)
        );

        if let Ok(ios_sdk) = resolve_iphoneos_sdk_path(None) {
            let tc_out = Command::new("/usr/bin/swiftc")
                .args([
                    "-typecheck",
                    "-D",
                    "DEBUG",
                    "-target",
                    "arm64-apple-ios17.0",
                    "-sdk",
                ])
                .arg(&ios_sdk)
                .arg(&hot_agent_path)
                .output()
                .expect("typechecking XCLoomDeviceAppHotAgent.swift against iphoneos SDK");
            assert!(
                tc_out.status.success(),
                "iphoneos -typecheck -D DEBUG failed:\n{}",
                String::from_utf8_lossy(&tc_out.stderr)
            );

            // Compile in Release (WITHOUT -D DEBUG) alongside a clean production symbol and verify
            // App Store 2.5.2 binary scanner reports ZERO hot-reload symbols/strings!
            let release_main = tmp.path().join("ReleaseProd.swift");
            let release_dylib = tmp.path().join("libReleaseProd.dylib");
            fs::write(
                &release_main,
                "public func productionTotal(_ a: Int, _ b: Int) -> Int { a + b }\n",
            )
            .unwrap();
            let rel_out = Command::new("/usr/bin/swiftc")
                .args([
                    "-emit-library",
                    "-O",
                    "-target",
                    "arm64-apple-ios17.0",
                    "-sdk",
                ])
                .arg(&ios_sdk)
                .arg(&release_main)
                .arg(&hot_agent_path)
                .arg("-o")
                .arg(&release_dylib)
                .output()
                .expect("compiling Release binary with XCLoomDeviceAppHotAgent.swift");
            assert!(
                rel_out.status.success(),
                "Release swiftc build failed:\n{}",
                String::from_utf8_lossy(&rel_out.stderr)
            );
            let markers =
                xcloom_core::macho::scan_macho_file_appstore_252_markers(&release_dylib).unwrap();
            assert!(
                markers.is_empty(),
                "Release build without -D DEBUG leaked App Store 2.5.2 markers: {markers:?}"
            );
        }
    }
}

#[test]
fn swiftc_flag_validator_blocks_plugin_rce_response_files_and_path_traversal() {
    let mat = cached_rsa2048_signing_material();
    let tmp = TempDir::new().unwrap();
    let valid_swift = tmp.path().join("SafePatch.swift");
    fs::write(&valid_swift, "public let answer = 42\n").unwrap();

    let malicious_cases: &[&[&str]] = &[
        &["@evil.rsp"],
        &["@/tmp/injected_flags.txt"],
        &["-load-plugin-executable", "/tmp/evil#EvilMacro"],
        &["-load-plugin-library", "/tmp/libevil.dylib"],
        &["-plugin-path", "/tmp/evil-plugins"],
        &["-plugin-path=/tmp/evil-plugins"],
        &["-external-plugin-path", "/tmp/evil#EvilMacro"],
        &["-in-process-plugin-server-path", "/tmp/evil-server"],
        &["-external-plugin-server-path", "/tmp/evil-server"],
        &["-plugin-server-path", "/tmp/evil-server"],
        &["-fplugin=/tmp/evil_clang.dylib"],
        &["-Xclang", "-load"],
        &["-Xfrontend", "-load-plugin-library"],
        &["-Xcc", "-fplugin=/tmp/evil.dylib"],
        &["-Xlinker", "-init"],
        &["-tools-directory", "/tmp/fake-bin"],
        &["-sdk", "/tmp/fake-sdk"],
        &["-o", "/tmp/overwritten"],
        &["-emit-executable"],
        &["-I", "../escape"],
        &["-F../escape"],
        &["-D", "BAD\0NUL"],
    ];

    for bad in malicious_cases {
        let owned: Vec<String> = bad.iter().map(|s| (*s).to_string()).collect();
        assert!(
            validate_device_hot_patch_swiftc_flags(&owned).is_err(),
            "expected malicious flags {:?} to be rejected",
            bad
        );
        let mut opts = DeviceHotPatchOptions::new(&valid_swift, "SafeMod", "TEAM99ABCD", 1);
        opts.extra_swiftc_flags = owned;
        assert!(
            compile_and_sign_device_hot_patch(&opts, mat).is_err(),
            "compile_and_sign_device_hot_patch must reject {:?} before invoking compiler",
            bad
        );
    }

    let mut traversal_inc = DeviceHotPatchOptions::new(&valid_swift, "SafeMod", "TEAM99ABCD", 1);
    traversal_inc.include_search_paths = vec![PathBuf::from("Headers/../../etc")];
    assert!(compile_and_sign_device_hot_patch(&traversal_inc, mat).is_err());

    let safe_flags: Vec<String> = [
        "-D",
        "DEBUG",
        "-DFEATURE_FAST_CHECKOUT",
        "-swift-version",
        "6",
        "-enable-upcoming-feature",
        "ExistentialAny",
        "-I",
        "Sources/CBridge/include",
        "-target",
        "arm64-apple-ios17.0",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    validate_device_hot_patch_swiftc_flags(&safe_flags).unwrap();
}

#[test]
fn private_0700_cache_dir_enforces_mode_and_rejects_symlinks_and_rebind_c_skips_dyld_cache() {
    // 1. Verify C constructor skips dyld shared cache (`MH_DYLIB_IN_CACHE` 0x80000000u + /System/ + /usr/lib/)
    //    and scopes ObjC XCLoomHotPatch_* classes strictly to `self_mh` via `dladdr`!
    assert!(XCLOOM_DEVICE_HOT_REBIND_C.contains("0x80000000u"));
    assert!(XCLOOM_DEVICE_HOT_REBIND_C.contains("\"/System/\""));
    assert!(XCLOOM_DEVICE_HOT_REBIND_C.contains("\"/usr/lib/\""));
    assert!(XCLOOM_DEVICE_HOT_REBIND_C.contains("cinfo.dli_fbase != (const void *)self_mh"));

    // 2. Verify private 0700 cache helper repairs permissive 0755 mode -> 0700 and rejects symlinks!
    let tmp = TempDir::new().unwrap();
    let priv_dir = tmp.path().join("xcloom-cache").join("rebind");
    fs::create_dir_all(&priv_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_0700_dir(&priv_dir).unwrap();
        let mode = fs::symlink_metadata(&priv_dir).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let real_target = tmp.path().join("attacker-target");
        fs::create_dir_all(&real_target).unwrap();
        let sym_dir = tmp.path().join("symlink-rebind");
        std::os::unix::fs::symlink(&real_target, &sym_dir).unwrap();
        assert!(ensure_private_0700_dir(&sym_dir).is_err());

        let root = per_user_xcloom_cache_root().unwrap();
        assert!(!root.starts_with("/tmp/xcloom-device-hot-rebind"));
        assert_eq!(fs::symlink_metadata(&root).unwrap().mode() & 0o777, 0o700);
    }
}

#[test]
fn select_physical_device_id_resolves_auto_and_aliases_instead_of_literal_auto() {
    let devs = vec![
        PhysicalDevice {
            udid: "OFFLINE-UDID-01".into(),
            coredevice_id: "CD-1".into(),
            name: "Drawer iPhone".into(),
            model: "iPhone 15".into(),
            os_version: "18.2".into(),
            transport: "unavailable".into(),
            pairing_state: "paired".into(),
        },
        PhysicalDevice {
            udid: "00008130-001A2B3C4D5E6F".into(),
            coredevice_id: "CD-2".into(),
            name: "QA Test iPhone 16 Pro".into(),
            model: "iPhone 16 Pro".into(),
            os_version: "18.4".into(),
            transport: "wired".into(),
            pairing_state: "paired".into(),
        },
    ];

    for alias in [
        "auto",
        "AUTO",
        "  Auto ",
        "",
        "connected",
        "first",
        "any",
        "default",
        "physical",
    ] {
        let resolved = select_physical_device_id_from_list(&devs, alias).unwrap();
        assert_eq!(
            resolved, "00008130-001A2B3C4D5E6F",
            "alias '{alias}' must resolve to paired reachable UDID, got '{resolved}'"
        );
    }

    // Empty list must error cleanly for `"auto"` rather than returning literal `"auto"`!
    let empty_err = select_physical_device_id_from_list(&[], "auto")
        .unwrap_err()
        .to_string();
    assert!(empty_err.contains("no physical Apple devices"));
}

#[test]
fn device_runner_client_sends_auth_token_and_surfaces_401_409_413_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        for step in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let mut tok_hdr = String::new();
            let mut cl = 0usize;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("x-xcloom-token") {
                        tok_hdr = v.trim().to_string();
                    } else if k.trim().eq_ignore_ascii_case("content-length") {
                        cl = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            if cl > 0 {
                let mut b = vec![0u8; cl];
                reader.read_exact(&mut b).unwrap();
            }

            let (code, body): (u16, &[u8]) = match step {
                0 => {
                    assert_eq!(tok_hdr, "wrong-token");
                    (401, br#"{"ok":false,"error":"unauthorized"}"#)
                }
                1 => {
                    assert_eq!(tok_hdr, "good-secret-token");
                    (
                        409,
                        br#"{"ok":false,"error":"reload_dylib_requires_target_app_hot_agent"}"#,
                    )
                }
                _ => {
                    assert_eq!(tok_hdr, "good-secret-token");
                    (
                        200,
                        br#"{"ok":true,"detail":"ok","layout_ms":2.5,"phys_footprint_bytes":40960000,"fps":null}"#,
                    )
                }
            };
            let hdr = format!(
                "HTTP/1.1 {code} Resp\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(hdr.as_bytes()).unwrap();
            stream.write_all(body).unwrap();
        }
    });

    // 1. Wrong token on /screenshot must immediately fail with 401 (never fall through to /source wireframe!)
    let bad_cli = DeviceRunnerClient::localhost(port).with_token("wrong-token");
    let auth_err = bad_cli.screenshot().unwrap_err().to_string();
    assert!(
        auth_err.contains("401"),
        "expected 401 error, got: {auth_err}"
    );

    // 2. Out-of-process UI-test runner returning 409 on /reload_dylib surfaces clear process-boundary message!
    let good_cli = DeviceRunnerClient::localhost(port).with_token("good-secret-token");
    let mut fake_macho = vec![0u8; 64];
    fake_macho[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    let conflict_err = good_cli
        .push_and_reload_dylib(1, &fake_macho)
        .unwrap_err()
        .to_string();
    assert!(
        conflict_err.contains("409")
            && conflict_err.contains("reload_dylib_requires_target_app_hot_agent"),
        "unexpected 409 error: {conflict_err}"
    );

    // 3. Valid token on /xcloom/act with `"fps": null` yields `fps == None` (no fake 60.0)!
    let act_res = good_cli
        .act(&DeviceActRequest {
            op: "tap".into(),
            target: None,
            x: Some(40.0),
            y: Some(80.0),
            to_x: None,
            to_y: None,
            duration_secs: None,
            text: None,
            button: None,
            return_tree: false,
            include_screenshot: false,
        })
        .unwrap();
    assert!(act_res.ok);
    assert_eq!(act_res.fps, None);
    assert_eq!(act_res.phys_footprint_bytes, Some(40_960_000));

    server.join().unwrap();
}

#[test]
fn devicectl_4gen_xcode_15_16_26_27_schemas_wifi_usb_and_missing_fields() {
    // 1. Xcode 15 schema (`hardwareProperties`, `deviceProperties`, `connectionProperties`, numeric `ecid` fallback)
    let xcode15 = r#"{
        "result": {
            "devices": [
                {
                    "identifier": "CD-XC15-USB",
                    "hardwareProperties": {"reality": "physical", "udid": "00008110-1515", "marketingName": "iPhone 13 Pro"},
                    "deviceProperties": {"name": "Founder iPhone 13", "osVersionNumber": "16.7.2"},
                    "connectionProperties": {"transportType": "usb", "tunnelState": "connected", "pairingState": "paired"}
                },
                {
                    "identifier": "CD-XC15-ECID",
                    "hardwareProperties": {"ecid": 12345678901234, "productType": "iPad14,5"},
                    "connectionProperties": {"localHostConnectionType": "wifi", "pairingState": "paired"}
                }
            ]
        }
    }"#;
    let d15 = parse_devicectl_devices_json(xcode15).unwrap();
    assert_eq!(d15.len(), 2);
    assert_eq!(d15[0].transport, "wired");
    assert_eq!(d15[0].os_version, "16.7.2");
    assert_eq!(d15[1].udid, "12345678901234");
    assert_eq!(d15[1].model, "iPad14,5");
    assert_eq!(d15[1].name, "Apple Device");
    assert_eq!(d15[1].transport, "localNetwork");

    // 2. Xcode 16 schema: idle CoreDevice RSD `tunnelState: "disconnected"` on plugged-in `wired` & reachable `localNetwork` vs truly `unavailable`!
    let xcode16 = r#"{
        "result": {
            "devices": [
                {
                    "identifier": "CD-XC16-OFFLINE",
                    "hardwareProperties": {"reality": "physical", "udid": "OFF-16", "marketingName": "iPhone 15"},
                    "deviceProperties": {"name": "Drawer Phone", "osVersionNumber": "18.1"},
                    "connectionProperties": {"tunnelState": "unavailable", "pairingState": "paired"}
                },
                {
                    "identifier": "CD-XC16-WIFI",
                    "hardwareProperties": {"reality": "physical", "udid": "WIFI-16", "marketingName": "iPhone 16 Pro"},
                    "deviceProperties": {"name": "Desk Wi-Fi Phone", "osVersionNumber": "18.3"},
                    "connectionProperties": {"transportType": "localNetwork", "tunnelState": "disconnected", "pairingState": "paired"}
                },
                {
                    "identifier": "CD-XC16-USB",
                    "hardwareProperties": {"reality": "physical", "udid": "USB-16", "marketingName": "iPhone 16"},
                    "deviceProperties": {"name": "Bench USB Phone", "osVersionNumber": "18.3"},
                    "connectionProperties": {"transportType": "wired", "tunnelState": "disconnected", "pairingState": "paired"}
                }
            ]
        }
    }"#;
    let d16 = parse_devicectl_devices_json(xcode16).unwrap();
    let order16: Vec<(&str, &str)> = d16
        .iter()
        .map(|d| (d.udid.as_str(), d.transport.as_str()))
        .collect();
    assert_eq!(
        order16,
        vec![
            ("USB-16", "wired"),
            ("WIFI-16", "localNetwork"),
            ("OFF-16", "unavailable"),
        ]
    );

    // 3. Xcode 26 & Xcode 27+ schemas: UTF-8 BOM, nested `properties.{hardware,software,connection,device}`, `isSimulator: true` filter, missing optional fields
    let xcode26_27 = "\u{feff}{
        \"devices\": [
            {
                \"identifier\": \"SIM-27\",
                \"properties\": {\"hardware\": {\"isSimulator\": true, \"udid\": \"SIM-UDID\"}}
            },
            {
                \"coreDeviceIdentifier\": \"CD-XC26\",
                \"properties\": {
                    \"hardware\": {\"reality\": \"physical\", \"udid\": \"XC26-WIFI\", \"deviceType\": \"iPhone18,1\"},
                    \"device\": {\"name\": \"QA iPhone 17\", \"osVersionNumber\": \"26.2\"},
                    \"connection\": {\"transportType\": \"wireless\", \"pairingState\": \"paired\"}
                }
            },
            {
                \"identifier\": \"CD-XC27-MINIMAL\"
            }
        ]
    }";
    let d27 = parse_devicectl_devices_json(xcode26_27).unwrap();
    assert_eq!(d27.len(), 2);
    assert_eq!(d27[0].udid, "XC26-WIFI");
    assert_eq!(d27[0].transport, "localNetwork");
    assert_eq!(d27[0].model, "iPhone18,1");
    assert_eq!(d27[0].os_version, "26.2");
    assert_eq!(d27[1].udid, "CD-XC27-MINIMAL");
    assert_eq!(d27[1].name, "Apple Device");
    assert_eq!(d27[1].model, "Unknown");
    assert_eq!(d27[1].transport, "unknown");
}

#[test]
fn screenshot_masked_black_image_png_header_triggers_semantic_wireframe_fallback() {
    let mut black_img = RgbaImage {
        width: 24,
        height: 24,
        pixels: vec![0u8; 24 * 24 * 4],
    };
    for px in black_img.pixels.chunks_exact_mut(4) {
        px.copy_from_slice(&[1, 1, 2, 255]); // <= 2 channel DRM mask!
    }
    let black_png = encode_png_rgba(&black_img).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        for step in 0..2 {
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
            }
            if step == 0 {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
                    black_png.len()
                );
                stream.write_all(hdr.as_bytes()).unwrap();
                stream.write_all(&black_png).unwrap();
            } else {
                let tree = br#"{"value":{"type":"Application","frame":{"x":0,"y":0,"width":320,"height":480},"children":[{"type":"Button","label":"Confirm","enabled":false,"frame":{"x":16,"y":80,"width":120,"height":44}},{"type":"SecureTextField","label":"CVV","focused":true,"frame":{"x":16,"y":140,"width":120,"height":44}}]}}"#;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
                    tree.len()
                );
                stream.write_all(hdr.as_bytes()).unwrap();
                stream.write_all(tree).unwrap();
            }
            stream.flush().unwrap();
        }
    });

    let shot = DeviceRunnerClient::localhost(port).screenshot().unwrap();
    assert!(shot.is_wireframe_fallback);
    assert!(shot
        .fallback_reason
        .as_deref()
        .unwrap_or("")
        .contains("masked"));
    let decoded = decode_png_rgba(&shot.png_bytes).unwrap();
    assert_eq!((decoded.width, decoded.height), (320, 480));
    server.join().unwrap();
}

#[test]
fn vanilla_wda_404_fallback_executes_tap_and_tree_over_keep_alive() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        for _ in 0..3 {
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let path = req_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_string();
            let mut cl = 0usize;
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).unwrap();
                if h == "\r\n" || h.is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    cl = v.trim().parse().unwrap_or(0);
                }
            }
            if cl > 0 {
                let mut b = vec![0u8; cl];
                reader.read_exact(&mut b).unwrap();
            }
            let (code, body) = if path == "/xcloom/act" {
                (404, br#"{"error":"unknown command"}"#.to_vec())
            } else if path == "/wda/tap" {
                (200, br#"{"value":null,"sessionId":"wda-1"}"#.to_vec())
            } else {
                (
                    200,
                    br#"{"value":{"type":"Application","frame":{"x":0,"y":0,"width":393,"height":852},"children":[{"type":"Button","label":"Continue","frame":{"x":20,"y":400,"width":200,"height":44}}]}}"#.to_vec(),
                )
            };
            let hdr = format!(
                "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(hdr.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
            stream.flush().unwrap();
        }
    });

    let client = DeviceRunnerClient::localhost(port);
    let res = client
        .act(&DeviceActRequest {
            op: "tap".into(),
            target: None,
            x: Some(120.0),
            y: Some(420.0),
            to_x: None,
            to_y: None,
            duration_secs: None,
            text: None,
            button: None,
            return_tree: true,
            include_screenshot: false,
        })
        .unwrap();
    assert!(res.ok);
    assert!(!res.used_pipelined_endpoint);
    assert_eq!(res.tree.unwrap().element_count, 1);
    assert_eq!(client.connection_reuse_count(), 2);
    server.join().unwrap();
}

use proptest::prelude::*;
proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_wireframe_renderer_clamps_arbitrary_viewports_and_element_bounds(
        vw in -64.0f64..180.0f64,
        vh in -64.0f64..180.0f64,
        ex in -80.0f64..300.0f64,
        ey in -80.0f64..300.0f64,
        ew in -20.0f64..180.0f64,
        eh in -20.0f64..180.0f64,
        focused in any::<bool>(),
        secure in any::<bool>()
    ) {
        let snap = UiTreeSnapshot {
            udid: "PROP-DEV".into(),
            viewport_width: vw,
            viewport_height: vh,
            element_count: 1,
            elements: vec![crate::tree::UiElementNode {
                ref_id: "e1".into(),
                role: if secure { "SecureTextField".into() } else { "Button".into() },
                label: "Pay".into(),
                identifier: "pay.btn".into(),
                value: String::new(),
                enabled: true,
                focused,
                selected: false,
                x: ex,
                y: ey,
                width: ew,
                height: eh,
                depth: 1,
            }],
        };
        let png = render_wireframe_png(&snap).unwrap();
        let decoded = decode_png_rgba(&png).unwrap();
        prop_assert!((160..=1920).contains(&decoded.width));
        prop_assert!((160..=1920).contains(&decoded.height));
    }
}

/// S3 (physical device path): the edited file is compiled for `arm64-apple-ios` in its module
/// context (real swiftc + iPhoneOS SDK), signed, and only defines its own symbols.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn device_hot_patch_compiles_in_module_context_and_signs_only_edited_file_symbols() {
    let tmp = TempDir::new().unwrap();
    let module_dir = tmp.path().join("ShopApp");
    fs::create_dir_all(&module_dir).unwrap();
    let sibling = module_dir.join("PriceBook.swift");
    fs::write(
        &sibling,
        "struct PriceBook {\n    let unitCents: Int\n    func total(_ qty: Int) -> Int { qty * unitCents }\n}\n",
    )
    .unwrap();
    let edited = module_dir.join("CheckoutView.swift");
    fs::write(
        &edited,
        "public func xcloomCheckoutTotal(_ qty: Int) -> Int { PriceBook(unitCents: 1299).total(qty) }\n",
    )
    .unwrap();

    let mut alone = DeviceHotPatchOptions::new(&edited, "ShopApp", "TEAM99ABCD", 3);
    alone.out_dir = Some(tmp.path().join("alone"));
    let err = compile_and_sign_device_hot_patch(&alone, cached_p256_signing_material())
        .expect_err("without module context the sibling type is unknown");
    assert!(
        format!("{err:#}").contains("cannot find 'PriceBook' in scope"),
        "{err:#}"
    );

    let mut opts = DeviceHotPatchOptions::new(&edited, "ShopApp", "TEAM99ABCD", 4);
    opts.out_dir = Some(tmp.path().join("ctx"));
    opts.module_sources = vec![edited.clone(), sibling.clone()];
    let patch = compile_and_sign_device_hot_patch(&opts, cached_p256_signing_material()).unwrap();
    assert!(patch.dylib_path.ends_with("patch_4.dylib"));
    assert_eq!(&patch.dylib_bytes[..4], &[0xcf, 0xfa, 0xed, 0xfe]);
    let nm = Command::new("/usr/bin/nm")
        .arg("-m")
        .arg(&patch.dylib_path)
        .output()
        .unwrap();
    let syms = String::from_utf8_lossy(&nm.stdout);
    assert!(
        syms.lines()
            .any(|l| l.contains("xcloomCheckoutTotal") && !l.contains("(undefined)")),
        "{syms}"
    );
    assert!(
        syms.lines()
            .any(|l| l.contains("9PriceBook") && l.contains("(undefined)"))
            && !syms
                .lines()
                .any(|l| l.contains("9PriceBookV5total") && !l.contains("(undefined)")),
        "sibling symbols must remain external:\n{syms}"
    );
    assert!(
        !tmp.path().join("ctx").join("patch_4.o").exists(),
        "intermediate object is cleaned up"
    );
}

#[test]
fn devicectl_launch_passes_environment_via_child_prefix_not_argv() {
    let env = vec![
        (
            "XCLOOM_ROOM_TOKEN".to_string(),
            "rtk_secret_value".to_string(),
        ),
        (
            "XCLOOM_PAIR_SECRET".to_string(),
            "pair-secret-value".to_string(),
        ),
        ("DEVICECTL_CHILD_ALREADY".to_string(), "1".to_string()),
    ];
    let cmd =
        build_devicectl_launch_command("UDID-1", "com.example.app", &["-flag".to_string()], &env);
    let argv: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(argv
        .windows(2)
        .any(|w| w[0] == "--device" && w[1] == "UDID-1"));
    assert_eq!(&argv[argv.len() - 3..], &["com.example.app", "--", "-flag"]);
    assert!(!argv
        .iter()
        .any(|a| a.contains("secret") || a.contains("rtk_")));
    let envs: HashMap<String, String> = cmd
        .get_envs()
        .filter_map(|(k, v)| {
            Some((
                k.to_string_lossy().into_owned(),
                v?.to_string_lossy().into_owned(),
            ))
        })
        .collect();
    assert_eq!(
        envs.get("DEVICECTL_CHILD_XCLOOM_ROOM_TOKEN")
            .map(String::as_str),
        Some("rtk_secret_value")
    );
    assert_eq!(
        envs.get("DEVICECTL_CHILD_XCLOOM_PAIR_SECRET")
            .map(String::as_str),
        Some("pair-secret-value")
    );
    assert_eq!(
        envs.get("DEVICECTL_CHILD_ALREADY").map(String::as_str),
        Some("1")
    );
    // A token nobody else knows would make the agent refuse every request: the launch command
    // passes only what the caller gave it.
    assert!(
        !envs.contains_key("DEVICECTL_CHILD_XCLOOM_RUNNER_TOKEN"),
        "devicectl launch invented a runner token the caller cannot use"
    );
    let agent_env = agent_launch_env("caller-token-1", 8790);
    let with_agent = build_devicectl_launch_command("UDID-1", "com.example.app", &[], &agent_env);
    let agent_envs: HashMap<String, String> = with_agent
        .get_envs()
        .filter_map(|(k, v)| {
            Some((
                k.to_string_lossy().into_owned(),
                v?.to_string_lossy().into_owned(),
            ))
        })
        .collect();
    assert_eq!(
        agent_envs["DEVICECTL_CHILD_XCLOOM_RUNNER_TOKEN"],
        "caller-token-1"
    );
    assert_eq!(agent_envs["DEVICECTL_CHILD_XCLOOM_HOT_AGENT_PORT"], "8790");
}

#[test]
fn device_runner_client_sends_authorization_bearer_and_host_port() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut raw_headers = String::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 || line == "\r\n" {
                break;
            }
            raw_headers.push_str(&line);
        }
        assert!(
            raw_headers.contains(&format!("Host: 127.0.0.1:{port}\r\n")),
            "missing Host: 127.0.0.1:{port}:\n{raw_headers}"
        );
        assert!(
            raw_headers.contains("Authorization: Bearer bearer-secret-xyz\r\n"),
            "missing Authorization: Bearer header:\n{raw_headers}"
        );
        assert!(
            raw_headers.contains("X-XCLoom-Token: bearer-secret-xyz\r\n"),
            "missing X-XCLoom-Token header:\n{raw_headers}"
        );
        let body =
            r#"{"sessionId":"s1","value":{"ready":true,"os":{"name":"iOS","version":"18.0"}}}"#;
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(hdr.as_bytes()).unwrap();
        stream.write_all(body.as_bytes()).unwrap();
    });
    let st = DeviceRunnerClient::localhost(port)
        .with_token("bearer-secret-xyz")
        .status()
        .unwrap();
    assert!(st.ready);
    server.join().unwrap();
}

#[test]
fn swift_flag_split_and_driver_job_parsing() {
    let flags: Vec<String> = [
        "-I",
        "/a b",
        "-DDEBUG",
        "-lsqlite3",
        "-framework",
        "UIKit",
        "-L/x",
        "-swift-version",
        "5",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (compile, link) = split_swift_compile_and_link_flags(&flags);
    assert_eq!(
        compile,
        vec!["-I", "/a b", "-DDEBUG", "-swift-version", "5"]
    );
    assert_eq!(link, vec!["-lsqlite3", "-framework", "UIKit", "-L/x"]);
    assert_eq!(
        split_driver_job_line(
            r#"/usr/bin/swift-frontend -frontend -c -primary-file "/tmp/a b/A.swift" '/tmp/q x/B.swift' -o /tmp/A\ 1.o"#
        ),
        vec![
            "/usr/bin/swift-frontend",
            "-frontend",
            "-c",
            "-primary-file",
            "/tmp/a b/A.swift",
            "/tmp/q x/B.swift",
            "-o",
            "/tmp/A 1.o"
        ]
    );
}

#[test]
fn device_runner_act_tree_propagates_503_snapshot_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        reader.read_line(&mut req_line).unwrap();
        assert!(req_line.starts_with("POST /xcloom/act "), "{req_line}");
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 || line == "\r\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
        let mut body_buf = vec![0u8; content_len];
        reader.read_exact(&mut body_buf).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body_buf).unwrap();
        assert_eq!(parsed["op"], "tree");

        let resp_body = r#"{"ok":false,"error":"snapshot_failed","detail":"XCUIApplication.snapshot() failed: mock error"}"#;
        let hdr = format!(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            resp_body.len()
        );
        stream.write_all(hdr.as_bytes()).unwrap();
        stream.write_all(resp_body.as_bytes()).unwrap();
    });

    let err = DeviceRunnerClient::localhost(port)
        .with_token("tok")
        .act(&DeviceActRequest {
            op: "tree".into(),
            target: None,
            x: None,
            y: None,
            to_x: None,
            to_y: None,
            duration_secs: None,
            text: None,
            button: None,
            return_tree: true,
            include_screenshot: false,
        })
        .expect_err("503 snapshot_failed from /xcloom/act must fail loudly");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("XCUIApplication.snapshot() failed") || msg.contains("snapshot_failed"),
        "{msg}"
    );
    assert!(msg.contains("503"), "{msg}");
    server.join().unwrap();
}

#[test]
fn device_runner_status_parses_active_bundle_id_and_ensure_app_attached_calls_wda_launch() {
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let active_bundle = Arc::new(Mutex::new("com.apple.springboard".to_string()));
    let launch_calls = Arc::new(Mutex::new(Vec::<Value>::new()));

    let active_srv = Arc::clone(&active_bundle);
    let launches_srv = Arc::clone(&launch_calls);
    let server = thread::spawn(move || {
        // Expect 6 requests:
        // 1. GET /status -> com.apple.springboard
        // 2. GET /status (from ensure_app_attached("com.acme.Demo")) -> com.apple.springboard
        // 3. POST /wda/apps/launch {"bundleId":"com.acme.Demo","arguments":[]} -> updates active
        // 4. GET /status (from second ensure_app_attached("com.acme.Demo")) -> com.acme.Demo (skip launch)
        // 5. GET /status (from ensure_app_attached("com.acme.Other")) -> com.acme.Demo
        // 6. POST /wda/apps/launch {"bundleId":"com.acme.Other","arguments":[]} -> updates active
        let mut handled = 0usize;
        while handled < 6 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                if handled >= 6 {
                    break;
                }
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    break;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let mut cl = 0usize;
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = h.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        cl = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut req_body = vec![0u8; cl];
                if cl > 0 {
                    reader.read_exact(&mut req_body).unwrap();
                }
                handled += 1;

                let resp_body = match (method, path) {
                    ("GET", "/status") => {
                        let cur = active_srv.lock().unwrap().clone();
                        json!({
                            "sessionId": "xcloom-1",
                            "value": {
                                "ready": true,
                                "runner": "xcloom-device-runner",
                                "activeBundleId": cur,
                                "os": {"name": "iOS", "version": "27.1"}
                            }
                        })
                        .to_string()
                    }
                    ("POST", "/wda/apps/launch") => {
                        let body_json: Value = serde_json::from_slice(&req_body).unwrap();
                        let bid = body_json["bundleId"].as_str().unwrap().to_string();
                        *active_srv.lock().unwrap() = bid.clone();
                        launches_srv.lock().unwrap().push(body_json);
                        json!({"sessionId": "xcloom-1", "value": {"bundleId": bid}}).to_string()
                    }
                    other => panic!("unexpected request: {other:?}"),
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
                    resp_body.len()
                );
                stream.write_all(hdr.as_bytes()).unwrap();
                stream.write_all(resp_body.as_bytes()).unwrap();
            }
        }
    });

    let client = DeviceRunnerClient::localhost(port).with_token("tok");
    let st0 = client.status().unwrap();
    assert!(st0.ready);
    assert_eq!(
        st0.active_bundle_id.as_deref(),
        Some("com.apple.springboard")
    );

    // First attach switches off SpringBoard via POST /wda/apps/launch.
    assert!(client.ensure_app_attached("com.acme.Demo").unwrap());
    // Second attach to the same bundle ID sees activeBundleId == com.acme.Demo and skips relaunch.
    assert!(!client.ensure_app_attached("com.acme.Demo").unwrap());
    // Switching to another bundle ID triggers POST /wda/apps/launch again.
    assert!(client.ensure_app_attached("com.acme.Other").unwrap());
    // Blank bundle ID is rejected before hitting the network.
    assert!(client.ensure_app_attached("   ").is_err());

    server.join().unwrap();
    let calls = launch_calls.lock().unwrap();
    assert_eq!(calls.len(), 2, "expected exactly two launches: {calls:?}");
    assert_eq!(
        calls[0],
        json!({"bundleId": "com.acme.Demo", "arguments": []})
    );
    assert_eq!(
        calls[1],
        json!({"bundleId": "com.acme.Other", "arguments": []})
    );
}
