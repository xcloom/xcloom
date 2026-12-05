#![cfg(target_os = "macos")]

use axum::body::Body;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use futures_util::stream;
use serde_json::{json, Value};
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, ChildStdout, Command as TokioCommand};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use xcloom_sandbox::{
    assert_zero_tcc_media_symbols, compile_virtual_peripherals_dylib, compose_multi_surface_board,
    decode_png_to_rgba, generate_sine_wave_pcm16, inspect_undefined_symbols_nm,
    BoardComposeOptions, BoardImageFormat, ChaosProxyServer, NetworkProfile, RgbaFrame,
    ScenarioExecutor, ScenarioStep, StoreKitSimState, SurfaceCapture, SurfaceFrameSet, SurfaceKind,
    VirtualLocation, VirtualPeripheralController,
};

const SWIFT_SANDBOX_ORACLE_CLIENT: &str = r#"
import Foundation
import ImageIO

final class StreamingCollector: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var statusCode: Int = 0
    private var headers: [String: String] = [:]
    private var received = Data()
    private var completionError: String?
    private var continuation: CheckedContinuation<(Int, [String: String], Data, String?), Never>?

    func fetch(url: URL) async -> (Int, [String: String], Data, String?) {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.timeoutIntervalForRequest = 10
        cfg.timeoutIntervalForResource = 10
        let session = URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        return await withCheckedContinuation { cont in
            lock.lock()
            self.continuation = cont
            lock.unlock()

            var req = URLRequest(url: url)
            req.cachePolicy = .reloadIgnoringLocalCacheData
            let task = session.dataTask(with: req)
            task.resume()
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        if let httpResp = dataTask.response as? HTTPURLResponse {
            statusCode = httpResp.statusCode
            var map: [String: String] = [:]
            for (k, v) in httpResp.allHeaderFields {
                map["\(k)"] = "\(v)"
            }
            headers = map
        }
        received.append(data)
        lock.unlock()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        if let httpResp = task.response as? HTTPURLResponse {
            statusCode = httpResp.statusCode
            var map: [String: String] = [:]
            for (k, v) in httpResp.allHeaderFields {
                map["\(k)"] = "\(v)"
            }
            headers = map
        }
        if let error = error {
            completionError = "\(error)"
        }
        let result = (statusCode, headers, received, completionError)
        let cont = continuation
        continuation = nil
        lock.unlock()
        cont?.resume(returning: result)
    }
}

@main
struct SwiftSandboxOracleClient {
    static func writeJsonLine(_ obj: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: obj) else { return }
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data([0x0a]))
    }

    static func main() async {
        while let line = readLine(strippingNewline: true) {
            if line.isEmpty { continue }
            guard let data = line.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let cmd = obj["cmd"] as? String else {
                writeJsonLine(["ok": false, "error": "invalid_json"])
                continue
            }

            switch cmd {
            case "quit":
                writeJsonLine(["ok": true])
                return

            case "read_pcm":
                let maxSamples = (obj["max_samples"] as? NSNumber)?.uint32Value ?? 1024
                var samples = [Int16](repeating: 0, count: Int(maxSamples))
                var sampleRate: UInt32 = 0
                var channels: UInt16 = 0
                let rc = samples.withUnsafeMutableBufferPointer { buf -> Int32 in
                    xcloom_vp_read_pcm_i16(nil, buf.baseAddress, maxSamples, &sampleRate, &channels)
                }
                if rc < 0 {
                    writeJsonLine(["ok": false, "rc": rc])
                } else {
                    let slice = samples.prefix(Int(rc)).map { Int($0) }
                    writeJsonLine([
                        "ok": true,
                        "count": Int(rc),
                        "sample_rate": Int(sampleRate),
                        "channels": Int(channels),
                        "samples": slice,
                    ])
                }

            case "read_camera":
                var width: UInt32 = 0
                var height: UInt32 = 0
                let needed = xcloom_vp_read_camera_rgba(nil, nil, 0, &width, &height)
                if needed < 0 {
                    writeJsonLine(["ok": false, "rc": Int(needed)])
                } else {
                    var rgba = [UInt8](repeating: 0, count: Int(needed))
                    let got = rgba.withUnsafeMutableBufferPointer { buf -> Int32 in
                        xcloom_vp_read_camera_rgba(
                            nil,
                            buf.baseAddress,
                            UInt32(needed),
                            &width,
                            &height
                        )
                    }
                    if got < 0 {
                        writeJsonLine(["ok": false, "rc": Int(got)])
                    } else {
                        writeJsonLine([
                            "ok": true,
                            "width": Int(width),
                            "height": Int(height),
                            "bytes_len": Int(got),
                            "rgba": rgba.map { Int($0) },
                        ])
                    }
                }

            case "get_location":
                var loc = XCLoomVirtualLocation(lat: 0, lon: 0, accuracy_m: 0, signal_lost: 0)
                let rc = xcloom_vp_get_location(nil, &loc)
                if rc != 0 {
                    writeJsonLine(["ok": false, "rc": Int(rc)])
                } else {
                    writeJsonLine([
                        "ok": true,
                        "lat": loc.lat,
                        "lon": loc.lon,
                        "accuracy_m": loc.accuracy_m,
                        "signal_lost": Int(loc.signal_lost),
                    ])
                }

            case "get_storekit":
                let productId = obj["product_id"] as? String
                var stateBuf = [CChar](repeating: 0, count: 64)
                let rc: Int32 = stateBuf.withUnsafeMutableBufferPointer { buf in
                    if let pid = productId {
                        return pid.withCString { cPid in
                            xcloom_vp_get_storekit_entitlement(nil, cPid, buf.baseAddress, 64)
                        }
                    } else {
                        return xcloom_vp_get_storekit_entitlement(nil, nil, buf.baseAddress, 64)
                    }
                }
                if rc < 0 {
                    writeJsonLine(["ok": false, "rc": Int(rc)])
                } else {
                    let stateStr = String(cString: stateBuf)
                    writeJsonLine([
                        "ok": true,
                        "code": Int(rc),
                        "state": stateStr,
                    ])
                }

            case "fetch":
                guard let urlStr = obj["url"] as? String,
                      let url = URL(string: urlStr) else {
                    writeJsonLine(["ok": false, "error": "invalid_url"])
                    continue
                }
                let collector = StreamingCollector()
                let (status, respHeaders, bodyData, errStr) = await collector.fetch(url: url)
                writeJsonLine([
                    "ok": true,
                    "status": status,
                    "headers": respHeaders,
                    "bytes_len": bodyData.count,
                    "body": String(decoding: bodyData, as: UTF8.self),
                    "stream_error": errStr ?? NSNull(),
                ])

            case "verify_png":
                guard let path = obj["path"] as? String,
                      let pngData = try? Data(contentsOf: URL(fileURLWithPath: path)) as CFData,
                      let src = CGImageSourceCreateWithData(pngData, nil),
                      let cgImage = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
                    writeJsonLine(["ok": false, "error": "cgimagesource_decode_failed"])
                    continue
                }
                writeJsonLine([
                    "ok": true,
                    "width": cgImage.width,
                    "height": cgImage.height,
                ])

            default:
                writeJsonLine(["ok": false, "error": "unknown_cmd_\(cmd)"])
            }
        }
    }
}
"#;

struct CompiledDarwinOracle {
    _scratch: TempDir,
    dylib_path: PathBuf,
    swift_bin_path: PathBuf,
    undefined_symbols: Vec<String>,
}

fn require_darwin_tools() -> PathBuf {
    let clang_status = Command::new("clang")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("oracle tool missing: clang must be installed on macOS (never skip)");
    assert!(
        clang_status.success(),
        "clang --version exited non-zero: {clang_status}"
    );

    assert!(
        Path::new("/usr/bin/nm").is_file(),
        "oracle tool missing: /usr/bin/nm must be present on macOS (never skip)"
    );

    let swiftc_find = Command::new("xcrun")
        .args(["--find", "swiftc"])
        .output()
        .expect("oracle tool missing: xcrun --find swiftc must succeed on macOS (never skip)");
    assert!(
        swiftc_find.status.success(),
        "xcrun --find swiftc failed: {}",
        String::from_utf8_lossy(&swiftc_find.stderr)
    );
    let swiftc_path = PathBuf::from(String::from_utf8_lossy(&swiftc_find.stdout).trim());
    assert!(
        swiftc_path.is_file(),
        "resolved swiftc path does not exist: {}",
        swiftc_path.display()
    );
    swiftc_path
}

fn darwin_oracle_artifacts() -> &'static CompiledDarwinOracle {
    static FIXTURES: OnceLock<CompiledDarwinOracle> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let _swiftc_path = require_darwin_tools();

        let scratch = tempfile::Builder::new()
            .prefix("xcloom-sandbox-darwin-oracle-")
            .tempdir()
            .expect("creating TempDir for Darwin sandbox oracle");

        let compiled = compile_virtual_peripherals_dylib(scratch.path())
            .expect("compiling libXCLoomVirtualPeripherals.dylib with clang -Wall -Wextra -Werror");
        assert!(
            compiled.dylib_path.is_file(),
            "compiled dylib missing at {}",
            compiled.dylib_path.display()
        );

        let undefined_symbols = inspect_undefined_symbols_nm(&compiled.dylib_path)
            .expect("running /usr/bin/nm -u on libXCLoomVirtualPeripherals.dylib");
        assert_zero_tcc_media_symbols(&undefined_symbols)
            .expect("libXCLoomVirtualPeripherals.dylib must have zero TCC media/location symbols");

        let swift_src = scratch.path().join("SwiftSandboxOracleClient.swift");
        let swift_bin = scratch.path().join("swift-sandbox-oracle-client");
        std::fs::write(&swift_src, SWIFT_SANDBOX_ORACLE_CLIENT)
            .expect("writing SwiftSandboxOracleClient.swift");

        let mut cmd = Command::new("xcrun");
        for env_k in [
            "SWIFT_EXEC",
            "SWIFTC",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
        ] {
            cmd.env_remove(env_k);
        }
        let out = cmd
            .args([
                "swiftc",
                "-Onone",
                "-parse-as-library",
                "-import-objc-header",
            ])
            .arg(&compiled.header_path)
            .arg("-L")
            .arg(scratch.path())
            .arg("-lXCLoomVirtualPeripherals")
            .args(["-Xlinker", "-rpath", "-Xlinker"])
            .arg(scratch.path())
            .arg(&swift_src)
            .arg("-o")
            .arg(&swift_bin)
            .output()
            .expect("invoking xcrun swiftc for SwiftSandboxOracleClient");
        assert!(
            out.status.success(),
            "xcrun swiftc failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            swift_bin.is_file(),
            "compiled Swift oracle binary missing at {}",
            swift_bin.display()
        );

        CompiledDarwinOracle {
            _scratch: scratch,
            dylib_path: compiled.dylib_path,
            swift_bin_path: swift_bin,
            undefined_symbols,
        }
    })
}

struct SwiftDriverProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl SwiftDriverProcess {
    fn spawn(bin: &Path, vp_dir: &Path) -> Self {
        let mut cmd = TokioCommand::new(bin);
        cmd.env("XCLOOM_VP_DIR", vp_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().expect("spawning compiled Swift oracle process");
        let stdin = child.stdin.take().expect("taking Swift stdin");
        let stdout = BufReader::new(child.stdout.take().expect("taking Swift stdout"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    async fn call(&mut self, req: Value) -> Value {
        let mut line = serde_json::to_string(&req).unwrap();
        line.push('\n');
        self.stdin
            .write_all(line.as_bytes())
            .await
            .expect("writing command line to Swift oracle stdin");
        self.stdin
            .flush()
            .await
            .expect("flushing Swift oracle stdin");

        let mut resp_line = String::new();
        let n = self
            .stdout
            .read_line(&mut resp_line)
            .await
            .expect("reading JSON response from Swift oracle stdout");
        assert!(n > 0, "Swift oracle process closed stdout unexpectedly");
        serde_json::from_str(&resp_line)
            .unwrap_or_else(|e| panic!("invalid JSON from Swift oracle: {e}; raw='{resp_line}'"))
    }

    async fn quit(mut self) {
        let resp = self.call(json!({ "cmd": "quit" })).await;
        assert_eq!(resp["ok"], Value::Bool(true));
        let status = self.child.wait().await.expect("waiting for Swift oracle");
        assert!(status.success(), "Swift oracle exited non-zero: {status}");
    }
}

impl Drop for SwiftDriverProcess {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

struct OracleUpstream {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl OracleUpstream {
    async fn start(sse_chunks: Vec<String>) -> Self {
        let chunks = std::sync::Arc::new(sse_chunks);
        let app = Router::new()
            .route(
                "/api/ping",
                get(|| async { (StatusCode::OK, r#"{"status":"healthy","source":"origin"}"#) }),
            )
            .route(
                "/health",
                get(|| async { (StatusCode::OK, "origin-health-ok") }),
            )
            .route(
                "/events",
                get(move || {
                    let chunks = std::sync::Arc::clone(&chunks);
                    async move {
                        let items: Vec<Result<Bytes, io::Error>> =
                            chunks.iter().map(|c| Ok(Bytes::from(c.clone()))).collect();
                        let body = Body::from_stream(stream::iter(items));
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .header("cache-control", "no-cache")
                            .body(body)
                            .unwrap()
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });
        Self {
            addr,
            shutdown_tx: Some(tx),
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }
}

impl Drop for OracleUpstream {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

fn snapshot_utun_and_resolv() -> (Vec<String>, Option<Vec<u8>>) {
    let utuns = Command::new("/sbin/ifconfig")
        .arg("-l")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .filter(|s| s.starts_with("utun"))
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let resolv = std::fs::read("/etc/resolv.conf").ok();
    (utuns, resolv)
}

#[test]
fn darwin_virtual_peripherals_dylib_has_zero_tcc_symbols() {
    let artifacts = darwin_oracle_artifacts();
    assert!(artifacts.dylib_path.is_file());
    assert!(
        !artifacts.undefined_symbols.is_empty(),
        "nm -u must report real libc symbols from the compiled Mach-O dylib"
    );
    assert!(
        artifacts
            .undefined_symbols
            .iter()
            .any(|s| s.contains("fopen")),
        "expected libc fopen symbol in nm -u output: {:?}",
        artifacts.undefined_symbols
    );

    for forbidden in ["AVCapture", "AudioUnit", "AVAudioRecorder"] {
        assert!(
            !artifacts
                .undefined_symbols
                .iter()
                .any(|sym| sym.contains(forbidden)),
            "dylib unexpectedly referenced forbidden TCC symbol '{forbidden}': {:?}",
            artifacts.undefined_symbols
        );
    }
    assert_zero_tcc_media_symbols(&artifacts.undefined_symbols).unwrap();
}

#[tokio::test]
async fn darwin_swift_client_e2e_virtual_peripherals_and_4_step_chaos_scenario() {
    let (utuns_before, resolv_before) = snapshot_utun_and_resolv();
    let artifacts = darwin_oracle_artifacts();

    let vp_tmp = TempDir::new().unwrap();
    let vp = VirtualPeripheralController::new(vp_tmp.path()).unwrap();

    // Local upstream HTTP + SSE origin
    let sse_chunks = vec![
        "id: 1\ndata: frame-alpha-0001\n\n".to_string(), // 30 bytes
        "id: 2\ndata: frame-beta-0002\n\n".to_string(),  // 29 bytes
        "id: 3\ndata: frame-gamma-0003\n\n".to_string(), // 30 bytes
    ];
    let full_sse_payload = sse_chunks.concat();
    assert!(full_sse_payload.len() > 64);

    let upstream = OracleUpstream::start(sse_chunks).await;
    let proxy = ChaosProxyServer::start(upstream.base_url(), NetworkProfile::Clean)
        .await
        .unwrap();
    let mut executor = ScenarioExecutor::new(&proxy, &vp);

    let mut swift = SwiftDriverProcess::spawn(&artifacts.swift_bin_path, vp.dir());

    // Honesty check: before any audio/camera fixture is written, dylib returns explicit error (< 0)
    let missing_pcm = swift
        .call(json!({ "cmd": "read_pcm", "max_samples": 800 }))
        .await;
    assert_eq!(missing_pcm["ok"], Value::Bool(false));
    assert_eq!(missing_pcm["rc"], json!(-2));

    let missing_cam = swift.call(json!({ "cmd": "read_camera" })).await;
    assert_eq!(missing_cam["ok"], Value::Bool(false));
    assert_eq!(missing_cam["rc"], json!(-2));

    // Write real 440Hz sine-wave .wav fixture (800 samples, mono, 16 kHz)
    let expected_sine = generate_sine_wave_pcm16(440.0, 16_000, 1, 800, 0.8).unwrap();
    assert_eq!(expected_sine.samples.len(), 800);
    vp.write_audio_wav(&expected_sine).unwrap();

    let pcm_resp = swift
        .call(json!({ "cmd": "read_pcm", "max_samples": 800 }))
        .await;
    assert_eq!(
        pcm_resp["ok"],
        Value::Bool(true),
        "read_pcm failed: {pcm_resp}"
    );
    assert_eq!(pcm_resp["count"], json!(800));
    assert_eq!(pcm_resp["sample_rate"], json!(16_000));
    assert_eq!(pcm_resp["channels"], json!(1));
    let swift_samples: Vec<i16> = pcm_resp["samples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_i64().unwrap() as i16)
        .collect();
    assert_eq!(swift_samples, expected_sine.samples);
    assert!(
        swift_samples.iter().any(|&s| s > 20_000) && swift_samples.iter().any(|&s| s < -20_000),
        "Swift process must read real non-zero 440Hz sine-wave PCM samples"
    );

    // Write real camera RGBA fixture, read it from Swift, and stitch into a MultiSurfaceBoard
    let cam_rgba: Vec<u8> = vec![
        255, 0, 0, 255, 0, 255, 0, 255, // row 0
        0, 0, 255, 255, 255, 255, 0, 255, // row 1
    ];
    vp.write_camera_rgba(2, 2, &cam_rgba).unwrap();
    let cam_resp = swift.call(json!({ "cmd": "read_camera" })).await;
    assert_eq!(
        cam_resp["ok"],
        Value::Bool(true),
        "read_camera failed: {cam_resp}"
    );
    assert_eq!(cam_resp["width"], json!(2));
    assert_eq!(cam_resp["height"], json!(2));
    assert_eq!(cam_resp["bytes_len"], json!(16));
    let swift_rgba: Vec<u8> = cam_resp["rgba"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    assert_eq!(swift_rgba, cam_rgba);

    // Stitch Swift-read frame as MainApp while leaving other surfaces honestly Unavailable
    let board = compose_multi_surface_board(
        &SurfaceFrameSet::all_unavailable("surface not booted in headless Darwin oracle")
            .with_main_app(SurfaceCapture::Captured(
                RgbaFrame::new(2, 2, swift_rgba).unwrap(),
            )),
        BoardComposeOptions {
            padding: 2,
            background_rgba: [0, 0, 0, 0],
            format: BoardImageFormat::Png,
        },
    )
    .unwrap();
    assert_eq!(board.captured_count(), 1);
    assert_eq!(board.unavailable_surfaces().len(), 3);
    assert!(board
        .slot(SurfaceKind::DynamicIsland)
        .unwrap()
        .bounds
        .is_none());
    let decoded_board = decode_png_to_rgba(board.encoded_bytes.as_ref().unwrap()).unwrap();
    assert_eq!((decoded_board.width, decoded_board.height), (6, 6));
    let board_png_path = vp_tmp.path().join("board.png");
    std::fs::write(&board_png_path, board.encoded_bytes.as_ref().unwrap()).unwrap();
    let png_oracle = swift
        .call(json!({ "cmd": "verify_png", "path": board_png_path.to_string_lossy() }))
        .await;
    assert_eq!(
        png_oracle["ok"],
        Value::Bool(true),
        "Apple CGImageSource must decode pure-Rust board PNG: {png_oracle}"
    );
    assert_eq!(png_oracle["width"], json!(6));
    assert_eq!(png_oracle["height"], json!(6));

    // GPS tunnel -> street transition driven via ScenarioExecutor
    let tunnel_gps = VirtualLocation {
        lat: 37.7749295,
        lon: -122.4194155,
        accuracy_m: 250.0,
        signal_lost: true,
    };
    executor
        .apply_step(&ScenarioStep::SetGps(tunnel_gps))
        .unwrap();
    let loc_tunnel = swift.call(json!({ "cmd": "get_location" })).await;
    assert_eq!(loc_tunnel["ok"], Value::Bool(true));
    assert_eq!(loc_tunnel["signal_lost"], json!(1));
    assert!((loc_tunnel["lat"].as_f64().unwrap() - 37.7749295).abs() < 1e-6);
    assert!((loc_tunnel["lon"].as_f64().unwrap() - (-122.4194155)).abs() < 1e-6);
    assert!((loc_tunnel["accuracy_m"].as_f64().unwrap() - 250.0).abs() < 1e-4);

    let street_gps = VirtualLocation {
        lat: 37.7765432,
        lon: -122.4171234,
        accuracy_m: 3.25,
        signal_lost: false,
    };
    executor
        .apply_step(&ScenarioStep::SetGps(street_gps))
        .unwrap();
    let loc_street = swift.call(json!({ "cmd": "get_location" })).await;
    assert_eq!(loc_street["ok"], Value::Bool(true));
    assert_eq!(loc_street["signal_lost"], json!(0));
    assert!((loc_street["lat"].as_f64().unwrap() - 37.7765432).abs() < 1e-6);
    assert!((loc_street["lon"].as_f64().unwrap() - (-122.4171234)).abs() < 1e-6);
    assert!((loc_street["accuracy_m"].as_f64().unwrap() - 3.25).abs() < 1e-4);

    // StoreKit billing_retry entitlement check from Swift
    executor
        .apply_step(&ScenarioStep::SetStoreKit(StoreKitSimState::BillingRetry))
        .unwrap();
    let sk_resp = swift
        .call(json!({ "cmd": "get_storekit", "product_id": "com.example.pro.monthly" }))
        .await;
    assert_eq!(sk_resp["ok"], Value::Bool(true));
    assert_eq!(sk_resp["state"], json!("billing_retry"));
    assert_eq!(
        sk_resp["code"],
        json!(StoreKitSimState::BillingRetry.c_code())
    );

    // --- 4-Step Chaos Network Scenario driven through real ChaosProxyServer ---

    // Step 1: Clean (HTTP 200 + full SSE stream)
    executor
        .apply_step(&ScenarioStep::SetNetwork(NetworkProfile::Clean))
        .unwrap();
    let step1_http = swift
        .call(json!({ "cmd": "fetch", "url": format!("{}/api/ping", proxy.base_url()) }))
        .await;
    assert_eq!(step1_http["status"], json!(200));
    assert_eq!(
        step1_http["body"],
        json!(r#"{"status":"healthy","source":"origin"}"#)
    );
    assert!(step1_http["stream_error"].is_null());

    let step1_sse = swift
        .call(json!({ "cmd": "fetch", "url": format!("{}/events", proxy.base_url()) }))
        .await;
    assert_eq!(step1_sse["status"], json!(200));
    assert_eq!(step1_sse["body"], json!(full_sse_payload));
    assert!(step1_sse["stream_error"].is_null());

    // Step 2: MidStreamCut { cut_after_bytes: 32 } on SSE stream
    executor
        .apply_step(&ScenarioStep::SetNetwork(NetworkProfile::MidStreamCut {
            cut_after_bytes: 32,
        }))
        .unwrap();
    let step2_sse = swift
        .call(json!({ "cmd": "fetch", "url": format!("{}/events", proxy.base_url()) }))
        .await;
    assert_eq!(step2_sse["status"], json!(200));
    assert_eq!(
        step2_sse["bytes_len"],
        json!(32),
        "Swift URLSession must receive exact 32-byte prefix before mid-stream cut: {step2_sse}"
    );
    assert_eq!(step2_sse["body"].as_str().unwrap(), &full_sse_payload[..32]);
    let stream_err = step2_sse["stream_error"]
        .as_str()
        .expect("Swift URLSession must observe a transport/truncation error on MidStreamCut");
    assert!(
        stream_err.contains("NSURLErrorDomain") || stream_err.contains("-1005"),
        "expected NSURLErrorDomain/-1005 disconnect on MidStreamCut, got: {stream_err}"
    );

    // Step 3: HttpFault 502 on /api/ prefix (while /health still returns 200)
    executor
        .apply_step(&ScenarioStep::SetNetwork(NetworkProfile::HttpFault {
            path_prefix: "/api/".to_string(),
            status_code: 502,
            body: b"bad-gateway-chaos".to_vec(),
        }))
        .unwrap();
    let step3_fault = swift
        .call(json!({ "cmd": "fetch", "url": format!("{}/api/ping", proxy.base_url()) }))
        .await;
    assert_eq!(step3_fault["status"], json!(502));
    assert_eq!(step3_fault["body"], json!("bad-gateway-chaos"));
    assert!(step3_fault["stream_error"].is_null());

    let step3_health = swift
        .call(json!({ "cmd": "fetch", "url": format!("{}/health", proxy.base_url()) }))
        .await;
    assert_eq!(step3_health["status"], json!(200));
    assert_eq!(step3_health["body"], json!("origin-health-ok"));

    // Step 4: Clean recovery (HTTP 200 + full SSE recovery)
    executor
        .apply_step(&ScenarioStep::SetNetwork(NetworkProfile::Clean))
        .unwrap();
    let step4_http = swift
        .call(json!({ "cmd": "fetch", "url": format!("{}/api/ping", proxy.base_url()) }))
        .await;
    assert_eq!(step4_http["status"], json!(200));
    assert_eq!(
        step4_http["body"],
        json!(r#"{"status":"healthy","source":"origin"}"#)
    );
    assert!(step4_http["stream_error"].is_null());

    let step4_sse = swift
        .call(json!({ "cmd": "fetch", "url": format!("{}/events", proxy.base_url()) }))
        .await;
    assert_eq!(step4_sse["status"], json!(200));
    assert_eq!(step4_sse["body"], json!(full_sse_payload));
    assert!(step4_sse["stream_error"].is_null());

    swift.quit().await;
    proxy.shutdown().await;

    // Verify zero host network mutation (utun & /etc/resolv.conf untouched)
    let (utuns_after, resolv_after) = snapshot_utun_and_resolv();
    assert_eq!(
        utuns_before, utuns_after,
        "host utun kernel interfaces must remain untouched"
    );
    assert_eq!(
        resolv_before, resolv_after,
        "/etc/resolv.conf must remain untouched"
    );
}
