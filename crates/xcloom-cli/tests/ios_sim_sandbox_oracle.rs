//! Real macOS/Xcode T1 oracle tests for `xcloom sandbox build-peripherals --platform ios-simulator`,
//! App Store Guideline 2.5.2 Mach-O residue enforcement (original name and renamed
//! `libInnocentHelper.dylib`), `xcloom sandbox run-sim` fail-closed guards, and a positive-control
//! unmodified Swift iOS app oracle proving:
//!   - Real `CLLocationManager` GPS delivery (`simctl location`), `SIGKILL` dirty-marker recovery on
//!     a subsequent no-location run, and explicit refusal of `signal_lost`/`accuracy_m`
//!   - Targeted `NSURLSession` `protocolClasses` swizzling for `https://`, `URLSession.shared`,
//!     `.default`, `.ephemeral`, and `302 /redirect -> /api/fault/redir` without body splicing
//!   - Native preservation of `HTTPCookieStorage.shared` cookies, `URLSessionWebSocketTask` echo,
//!     and custom `ServerTrust` TLS certificate pinning rejection on non-matching requests

#![cfg(target_os = "macos")]

use serde_json::{json, Value};
use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use xcloom_core::macho::scan_macho_file_appstore_252_markers;
use xcloom_pack::preflight::enforce_appstore_252_hard_gate;
use xcloom_sim::{
    get_simulator_app_data_container, has_dirty_sim_location_marker, host_simulator_arch,
    list_sim_devices, mark_sim_location_dirty_with_pid, pick_shutdown_iphone_simulator,
    read_dirty_sim_location_marker, validate_explicit_sim_udid, verify_ios_simulator_dylib_file,
    MachOBuildPlatform, SimBootGuard,
};

fn xcloom_bin() -> &'static str {
    env!("CARGO_BIN_EXE_xcloom")
}

/// Resolve one `Shutdown` iPhone simulator UDID without booting it, honoring `XCLOOM_SIM_UDID`
/// when set so fail-closed checks never touch another agent's simulator.
fn resolve_shutdown_oracle_udid() -> String {
    if let Ok(raw_udid) = std::env::var("XCLOOM_SIM_UDID") {
        let trimmed = raw_udid.trim();
        if !trimmed.is_empty() {
            let udid = validate_explicit_sim_udid(trimmed)
                .expect("XCLOOM_SIM_UDID must be a valid explicit simulator UUID");
            let devices = list_sim_devices(false).expect("list simulators for XCLOOM_SIM_UDID");
            let dev = devices
                .iter()
                .find(|d| d.udid.eq_ignore_ascii_case(udid))
                .unwrap_or_else(|| panic!("XCLOOM_SIM_UDID {udid} not found in CoreSimulator"));
            assert!(
                dev.state.eq_ignore_ascii_case("Shutdown"),
                "XCLOOM_SIM_UDID '{}' ({udid}) is '{}' (already Booted); refusing to touch an already-booted simulator",
                dev.name,
                dev.state
            );
            return dev.udid.clone();
        }
    }
    pick_shutdown_iphone_simulator()
        .expect("expected at least one Shutdown iPhone simulator")
        .udid
}

/// Boot one `Shutdown` iPhone simulator respecting `XCLOOM_SIM_UDID`:
/// - When `XCLOOM_SIM_UDID` is set, refuses to adopt or shut down if already `Booted`, and boots
///   that exact UDID through the canonical boot resolver when `Shutdown`.
/// - When unset, selects a native Xcode-named `Shutdown` iPhone skipping `"already booted"` races.
fn boot_oracle_simulator() -> SimBootGuard {
    if let Ok(raw_udid) = std::env::var("XCLOOM_SIM_UDID") {
        let trimmed = raw_udid.trim();
        if !trimmed.is_empty() {
            let udid = validate_explicit_sim_udid(trimmed)
                .expect("XCLOOM_SIM_UDID must be a valid explicit simulator UUID");
            let devices = list_sim_devices(false).expect("list simulators for XCLOOM_SIM_UDID");
            let dev = devices
                .iter()
                .find(|d| d.udid.eq_ignore_ascii_case(udid))
                .unwrap_or_else(|| panic!("XCLOOM_SIM_UDID {udid} not found in CoreSimulator"));
            assert!(
                dev.state.eq_ignore_ascii_case("Shutdown"),
                "XCLOOM_SIM_UDID '{}' ({udid}) is '{}' (already Booted); refusing to adopt or shut down an already-booted simulator",
                dev.name,
                dev.state
            );
            return SimBootGuard::boot_shutdown(udid)
                .expect("boot XCLOOM_SIM_UDID through the boot resolver");
        }
    }
    SimBootGuard::boot_any_shutdown_iphone()
        .expect("boot a fresh native Xcode-named Shutdown iPhone simulator")
}

/// Local Python HTTP + RFC 6455 WebSocket + self-signed HTTPS test server (zero extra Rust deps).
const ORACLE_TEST_SERVER_PY: &str = r#"
import base64
import hashlib
import http.server
import json
import socketserver
import ssl
import struct
import sys
import threading

cert_path = sys.argv[1]
key_path = sys.argv[2]

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

def recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def handle_ws_echo(conn):
    hdr = recv_exact(conn, 2)
    if not hdr:
        return
    b0, b1 = hdr[0], hdr[1]
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    length = b1 & 0x7F
    if length == 126:
        ext = recv_exact(conn, 2)
        if not ext:
            return
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = recv_exact(conn, 8)
        if not ext:
            return
        length = struct.unpack("!Q", ext)[0]
    mask = recv_exact(conn, 4) if masked else b""
    payload = recv_exact(conn, length) if length > 0 else b""
    if payload is None:
        return
    if masked:
        payload = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
    if opcode == 0x1:
        reply = b"echo:" + payload
        if len(reply) < 126:
            frame = bytes([0x81, len(reply)]) + reply
        else:
            frame = bytes([0x81, 126]) + struct.pack("!H", len(reply)) + reply
        conn.sendall(frame)
        # Send clean close frame after echo
        conn.sendall(bytes([0x88, 0x00]))

class OracleHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def send_json(self, status, obj, extra_headers=None):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/ws", "/api/fault/ws") and "websocket" in (self.headers.get("Upgrade") or "").lower():
            ws_key = self.headers.get("Sec-WebSocket-Key", "").strip()
            accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n"
                "\r\n"
            ).encode("ascii")
            self.connection.sendall(resp)
            handle_ws_echo(self.connection)
            self.close_connection = True
            return

        if self.path == "/api/fault/orders":
            self.send_json(200, {"upstream": "healthy-orders-200"})
        elif self.path == "/api/fault/redir":
            self.send_json(200, {"real": True})
        elif self.path == "/api/blackhole/hang":
            self.send_json(200, {"blackhole_upstream": "ok"})
        elif self.path == "/health":
            self.send_json(200, {"upstream": "healthy-ok-200"})
        elif self.path == "/redirect":
            body = b"moved"
            self.send_response(302)
            self.send_header("Location", "/api/fault/redir")
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/set-cookie":
            self.send_json(200, {"set": True}, extra_headers=[("Set-Cookie", "srv=abc; Path=/")])
        elif self.path == "/echo-cookie":
            self.send_json(200, {"cookie": self.headers.get("Cookie", "")})
        elif self.path == "/pin-check":
            self.send_json(200, {"tls": "ok"})
        else:
            self.send_json(404, {"not_found": self.path})

    def log_message(self, fmt, *args):
        pass

class ThreadedServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

http_srv = ThreadedServer(("127.0.0.1", 0), OracleHandler)
https_srv = ThreadedServer(("127.0.0.1", 0), OracleHandler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True)

t1 = threading.Thread(target=http_srv.serve_forever, daemon=True)
t2 = threading.Thread(target=https_srv.serve_forever, daemon=True)
t1.start()
t2.start()

print(json.dumps({"http_port": http_srv.server_address[1], "https_port": https_srv.server_address[1]}), flush=True)
t1.join()
"#;

struct OracleServerGuard {
    http_port: u16,
    https_port: u16,
    child: Child,
}

impl OracleServerGuard {
    fn start(work_dir: &Path) -> Self {
        let cert_path = work_dir.join("server.crt");
        let key_path = work_dir.join("server.key");
        let ssl_gen = Command::new("/usr/bin/openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key_path.to_str().unwrap(),
                "-out",
                cert_path.to_str().unwrap(),
                "-subj",
                "/CN=127.0.0.1",
                "-days",
                "1",
            ])
            .output()
            .expect("generate self-signed TLS cert via openssl");
        assert!(
            ssl_gen.status.success(),
            "openssl cert generation failed: {}",
            String::from_utf8_lossy(&ssl_gen.stderr)
        );

        let script_path = work_dir.join("oracle_server.py");
        fs::write(&script_path, ORACLE_TEST_SERVER_PY).expect("write oracle_server.py");

        let mut child = Command::new("/usr/bin/python3")
            .arg(&script_path)
            .arg(&cert_path)
            .arg(&key_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn python3 oracle_server.py");

        let stdout = child.stdout.take().expect("oracle_server stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .expect("read oracle_server port line");
        let info: Value = serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("invalid oracle_server startup JSON '{line}': {e}"));
        let http_port = info["http_port"].as_u64().expect("http_port") as u16;
        let https_port = info["https_port"].as_u64().expect("https_port") as u16;

        Self {
            http_port,
            https_port,
            child,
        }
    }
}

impl Drop for OracleServerGuard {
    fn drop(&mut self) {
        let _kill = self.child.kill();
        let _wait = self.child.wait();
    }
}

fn create_minimal_app_bundle(
    root: &Path,
    name: &str,
    embedded_dylib: &Path,
    dylib_name: &str,
) -> PathBuf {
    let app_dir = root.join(format!("{name}.app"));
    let frameworks_dir = app_dir.join("Frameworks");
    fs::create_dir_all(&frameworks_dir).expect("create TestApp.app/Frameworks");

    let info_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>TestApp</string>
    <key>CFBundleIdentifier</key>
    <string>dev.xcloom.sandbox.preflight.testapp</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>TestApp</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSRequiresIPhoneOS</key>
    <true/>
    <key>MinimumOSVersion</key>
    <string>17.0</string>
</dict>
</plist>
"#;
    fs::write(app_dir.join("Info.plist"), info_plist).expect("write Info.plist");

    let main_c = root.join(format!("{name}_main.c"));
    fs::write(&main_c, "int main(void) { return 0; }\n").expect("write minimal main.c");
    let main_bin = app_dir.join("TestApp");
    let compile = Command::new("/usr/bin/clang")
        .args(["-O2", "-o"])
        .arg(&main_bin)
        .arg(&main_c)
        .output()
        .expect("compile minimal TestApp main binary");
    assert!(
        compile.status.success(),
        "failed to compile minimal main binary: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    fs::copy(embedded_dylib, frameworks_dir.join(dylib_name))
        .expect("copy compiled virtual peripherals dylib into .app/Frameworks/");
    app_dir
}

/// Unmodified Swift iOS app (ZERO `dlsym`, ZERO `XCLOOM_*` env reads) exercising:
///   - `CLLocationManager`
///   - `URLSession.shared`, custom `URLSession(configuration: .default)`, `.ephemeral`
///   - `https://chaos.invalid/api/fault/orders`
///   - `302 /redirect -> /api/fault/redir`
///   - `HTTPCookieStorage.shared` cookie roundtrip (`/set-cookie` -> `/echo-cookie`)
///   - `URLSessionWebSocketTask` echo (`ws://127.0.0.1:<http_port>/ws`)
///   - Custom `ServerTrust` certificate pinning delegate rejecting `https://127.0.0.1:<https_port>/pin-check`
const POSITIVE_CONTROL_APP_SWIFT: &str = r#"
import CoreLocation
import Foundation
import UIKit

final class RejectingPinDelegate: NSObject, URLSessionDelegate {
    private let lock = NSLock()
    var challengeReceived = false

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust {
            lock.lock()
            challengeReceived = true
            lock.unlock()
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.performDefaultHandling, nil)
    }

    func didReceiveServerTrustChallenge() -> Bool {
        lock.lock()
        let v = challengeReceived
        lock.unlock()
        return v
    }
}

final class AppDelegate: UIResponder, UIApplicationDelegate, CLLocationManagerDelegate {
    var window: UIWindow?
    private let launchDate = Date()
    private var locationManager: CLLocationManager?
    private var requestLocManager: CLLocationManager?
    private var pinDelegate: RejectingPinDelegate?
    private let lock = NSLock()
    private var observedLat: Double?
    private var observedLon: Double?
    private var observedTimestamp: Double?
    private var observedFresh: Bool = false
    private var requestLocDone = false
    private var networkDone = false
    private var wroteResult = false
    private var results: [String: Any] = [:]

    func application(
        _ application: UIApplication,
        configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let cfg = UISceneConfiguration(name: "Default", sessionRole: connectingSceneSession.role)
        cfg.delegateClass = SceneDelegate.self
        return cfg
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        let lm = CLLocationManager()
        lm.delegate = self
        lm.desiredAccuracy = kCLLocationAccuracyBest
        self.locationManager = lm
        lm.startUpdatingLocation()

        // Also issue a delayed single-shot requestLocation() after 1.5s.
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            let rlm = CLLocationManager()
            rlm.delegate = self
            rlm.desiredAccuracy = kCLLocationAccuracyBest
            self.requestLocManager = rlm
            rlm.requestLocation()
        }

        let localBase = (Bundle.main.object(forInfoDictionaryKey: "ControlLocalBaseURL") as? String) ?? ""
        let localWs = (Bundle.main.object(forInfoDictionaryKey: "ControlLocalWSURL") as? String) ?? ""
        let localFaultWs = (Bundle.main.object(forInfoDictionaryKey: "ControlFaultPathWSURL") as? String) ?? ""
        let localPinHttps = (Bundle.main.object(forInfoDictionaryKey: "ControlPinHTTPSURL") as? String) ?? ""
        let httpsFault = (Bundle.main.object(forInfoDictionaryKey: "ControlHTTPSFaultURL") as? String) ?? ""

        let group = DispatchGroup()

        let runFetch: (String, URLSession, String) -> Void = { key, session, urlStr in
            guard let url = URL(string: urlStr) else {
                self.lock.lock()
                self.results[key] = ["status": 0, "error": "invalid_url"]
                self.lock.unlock()
                return
            }
            group.enter()
            var req = URLRequest(url: url)
            req.cachePolicy = .reloadIgnoringLocalCacheData
            req.timeoutInterval = 4.0
            let task = session.dataTask(with: req) { data, response, error in
                var entry: [String: Any] = ["url": urlStr]
                if let http = response as? HTTPURLResponse {
                    entry["status"] = http.statusCode
                    entry["response_url"] = http.url?.absoluteString ?? ""
                } else {
                    entry["status"] = 0
                }
                if let data = data, let text = String(data: data, encoding: .utf8) {
                    entry["body"] = text
                }
                if let error = error {
                    entry["error"] = error.localizedDescription
                }
                self.lock.lock()
                self.results[key] = entry
                self.lock.unlock()
                group.leave()
            }
            task.resume()
        }

        let customDefaultSession = URLSession(configuration: URLSessionConfiguration.default)
        let customEphemeralSession = URLSession(configuration: URLSessionConfiguration.ephemeral)

        runFetch("https_shared_fault", URLSession.shared, httpsFault)
        runFetch("shared_local_fault", URLSession.shared, "\(localBase)/api/fault/orders")
        runFetch("shared_local_health", URLSession.shared, "\(localBase)/health")
        runFetch("custom_default_fault", customDefaultSession, "\(localBase)/api/fault/orders")
        runFetch("custom_default_health", customDefaultSession, "\(localBase)/health")
        runFetch("custom_ephemeral_fault", customEphemeralSession, "\(localBase)/api/fault/orders")
        runFetch("redirect_to_fault", URLSession.shared, "\(localBase)/redirect")

        // Cookie roundtrip via HTTPCookieStorage.shared (set appck=1, hit /set-cookie -> /echo-cookie).
        if let localURL = URL(string: localBase), let host = localURL.host {
            group.enter()
            let storage = HTTPCookieStorage.shared
            for existing in storage.cookies(for: localURL) ?? [] {
                storage.deleteCookie(existing)
            }
            if let appCookie = HTTPCookie(properties: [
                .domain: host,
                .path: "/",
                .name: "appck",
                .value: "1",
            ]) {
                storage.setCookie(appCookie)
            }
            var setReq = URLRequest(url: URL(string: "\(localBase)/set-cookie")!)
            setReq.cachePolicy = .reloadIgnoringLocalCacheData
            URLSession.shared.dataTask(with: setReq) { _, _, setErr in
                if let setErr = setErr {
                    self.lock.lock()
                    self.results["cookie_roundtrip"] = ["error": setErr.localizedDescription]
                    self.lock.unlock()
                    group.leave()
                    return
                }
                var echoReq = URLRequest(url: URL(string: "\(localBase)/echo-cookie")!)
                echoReq.cachePolicy = .reloadIgnoringLocalCacheData
                URLSession.shared.dataTask(with: echoReq) { data, resp, echoErr in
                    var entry: [String: Any] = [:]
                    if let http = resp as? HTTPURLResponse {
                        entry["status"] = http.statusCode
                    }
                    if let data = data, let text = String(data: data, encoding: .utf8) {
                        entry["body"] = text
                    }
                    if let echoErr = echoErr {
                        entry["error"] = echoErr.localizedDescription
                    }
                    let sharedNames = (HTTPCookieStorage.shared.cookies(for: localURL) ?? []).map { "\($0.name)=\($0.value)" }
                    entry["shared_storage"] = sharedNames
                    self.lock.lock()
                    self.results["cookie_roundtrip"] = entry
                    self.lock.unlock()
                    group.leave()
                }.resume()
            }.resume()
        }

        // URLSessionWebSocketTask echo helper (used for both non-matching /ws and fault-path-matching /api/fault/ws).
        let runWsEcho: (String, String, String) -> Void = { key, urlStr, msg in
            guard let wsURL = URL(string: urlStr) else { return }
            group.enter()
            let wsTask = URLSession.shared.webSocketTask(with: wsURL)
            wsTask.resume()
            wsTask.send(.string(msg)) { sendErr in
                if let sendErr = sendErr {
                    self.lock.lock()
                    self.results[key] = ["ok": false, "send_error": sendErr.localizedDescription]
                    self.lock.unlock()
                    wsTask.cancel()
                    group.leave()
                    return
                }
                wsTask.receive { result in
                    var entry: [String: Any] = [:]
                    switch result {
                    case .success(.string(let text)):
                        entry["ok"] = true
                        entry["received"] = text
                    case .success(.data(let d)):
                        entry["ok"] = true
                        entry["received"] = String(data: d, encoding: .utf8) ?? ""
                    case .failure(let err):
                        entry["ok"] = false
                        entry["recv_error"] = err.localizedDescription
                    @unknown default:
                        entry["ok"] = false
                    }
                    self.lock.lock()
                    self.results[key] = entry
                    self.lock.unlock()
                    wsTask.cancel(with: .normalClosure, reason: nil)
                    group.leave()
                }
            }
        }
        runWsEcho("websocket_echo", localWs, "hello-ws")
        runWsEcho("websocket_fault_path_echo", localFaultWs, "hello-fault-ws")

        // Blackhole probe with explicit timeoutIntervalForRequest = 2.0s measuring real elapsed_ms.
        if let bhURL = URL(string: "\(localBase)/api/blackhole/hang") {
            group.enter()
            let bhCfg = URLSessionConfiguration.default
            bhCfg.timeoutIntervalForRequest = 2.0
            let bhSession = URLSession(configuration: bhCfg)
            var bhReq = URLRequest(url: bhURL)
            bhReq.cachePolicy = .reloadIgnoringLocalCacheData
            bhReq.timeoutInterval = 2.0
            let started = Date()
            bhSession.dataTask(with: bhReq) { data, resp, err in
                let elapsedMs = Int(Date().timeIntervalSince(started) * 1000.0)
                var entry: [String: Any] = [
                    "url": bhURL.absoluteString,
                    "elapsed_ms": elapsedMs,
                    "status": (resp as? HTTPURLResponse)?.statusCode ?? 0,
                ]
                if let data = data, let text = String(data: data, encoding: .utf8) {
                    entry["body"] = text
                }
                if let err = err {
                    let nsErr = err as NSError
                    entry["error"] = err.localizedDescription
                    entry["error_code"] = nsErr.code
                    entry["error_domain"] = nsErr.domain
                }
                self.lock.lock()
                self.results["blackhole_probe"] = entry
                self.lock.unlock()
                bhSession.finishTasksAndInvalidate()
                group.leave()
            }.resume()
        }

        // Custom ServerTrust certificate pinning delegate rejecting self-signed cert.
        if let pinURL = URL(string: localPinHttps) {
            group.enter()
            let del = RejectingPinDelegate()
            self.pinDelegate = del
            let pinSession = URLSession(configuration: URLSessionConfiguration.default, delegate: del, delegateQueue: nil)
            var pinReq = URLRequest(url: pinURL)
            pinReq.cachePolicy = .reloadIgnoringLocalCacheData
            pinReq.timeoutInterval = 4.0
            pinSession.dataTask(with: pinReq) { _, resp, err in
                var entry: [String: Any] = [
                    "server_trust_challenge_received": del.didReceiveServerTrustChallenge(),
                    "status": (resp as? HTTPURLResponse)?.statusCode ?? 0,
                ]
                if let err = err {
                    entry["error"] = err.localizedDescription
                }
                self.lock.lock()
                self.results["tls_pinning_reject"] = entry
                self.lock.unlock()
                pinSession.finishTasksAndInvalidate()
                group.leave()
            }.resume()
        }

        group.notify(queue: .main) {
            self.lock.lock()
            self.networkDone = true
            let ready = (self.observedLat != nil) && self.requestLocDone
            self.lock.unlock()
            if ready {
                self.finishAndExit()
            }
        }

        // Hard safety deadline so baseline, blackhole (2s timeout), & no-location runs finish deterministically.
        DispatchQueue.main.asyncAfter(deadline: .now() + 4.5) {
            self.finishAndExit()
        }

        return true
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        if manager === locationManager {
            manager.startUpdatingLocation()
        }
    }

    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard let loc = locations.last else { return }
        lock.lock()
        if manager === requestLocManager {
            results["delayed_location"] = [
                "lat": loc.coordinate.latitude,
                "lon": loc.coordinate.longitude,
                "timestamp": loc.timestamp.timeIntervalSince1970,
            ]
            requestLocDone = true
        } else {
            observedLat = loc.coordinate.latitude
            observedLon = loc.coordinate.longitude
            observedTimestamp = loc.timestamp.timeIntervalSince1970
            manager.stopUpdatingLocation()
        }
        let ready = networkDone && requestLocDone
        lock.unlock()
        if ready {
            DispatchQueue.main.async {
                self.finishAndExit()
            }
        }
    }

    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        let nsErr = error as NSError
        lock.lock()
        if manager === requestLocManager {
            results["delayed_location_error"] = [
                "domain": nsErr.domain,
                "code": nsErr.code,
                "message": error.localizedDescription,
            ]
            requestLocDone = true
        } else {
            results["location_error"] = error.localizedDescription
            results["location_error_code"] = nsErr.code
        }
        let ready = networkDone && requestLocDone
        lock.unlock()
        if ready {
            DispatchQueue.main.async {
                self.finishAndExit()
            }
        }
    }

    private func finishAndExit() {
        lock.lock()
        if wroteResult {
            lock.unlock()
            return
        }
        wroteResult = true
        var payload = results
        payload["launch_timestamp"] = launchDate.timeIntervalSince1970
        if let lat = observedLat, let lon = observedLon {
            payload["location"] = [
                "lat": lat,
                "lon": lon,
                "timestamp": observedTimestamp ?? 0.0,
                "is_fresh": observedFresh,
            ]
        }
        payload["pid"] = Int(getpid())
        lock.unlock()

        if let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first {
            try? FileManager.default.createDirectory(at: docs, withIntermediateDirectories: true)
            let dest = docs.appendingPathComponent("control_result.json")
            do {
                let data = try JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted])
                try data.write(to: dest, options: .atomic)
            } catch {
                fputs("VPPositiveControl write error: \(error)\n", stderr)
                fflush(stderr)
            }
        }
        exit(0)
    }
}

@objc(SceneDelegate)
final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let winScene = scene as? UIWindowScene else { return }
        let win = UIWindow(windowScene: winScene)
        let vc = UIViewController()
        vc.view.backgroundColor = .white
        win.rootViewController = vc
        win.makeKeyAndVisible()
        self.window = win
    }
}

UIApplicationMain(
    CommandLine.argc,
    CommandLine.unsafeArgv,
    nil,
    NSStringFromClass(AppDelegate.self)
)
"#;

fn build_positive_control_ios_app(
    root: &Path,
    bundle_id: &str,
    local_base_url: &str,
    local_ws_url: &str,
    local_fault_ws_url: &str,
    local_pin_https_url: &str,
    https_fault_url: &str,
) -> PathBuf {
    let app_dir = root.join("VPPositiveControl.app");
    fs::create_dir_all(&app_dir).expect("create VPPositiveControl.app");

    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>VPPositiveControl</string>
    <key>CFBundleIdentifier</key>
    <string>{bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>VPPositiveControl</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSRequiresIPhoneOS</key>
    <true/>
    <key>MinimumOSVersion</key>
    <string>17.0</string>
    <key>NSLocationWhenInUseUsageDescription</key>
    <string>Location used to verify simulated GPS delivery.</string>
    <key>NSLocationAlwaysAndWhenInUseUsageDescription</key>
    <string>Location used to verify simulated GPS delivery.</string>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsLocalNetworking</key>
        <true/>
        <key>NSAllowsArbitraryLoads</key>
        <true/>
    </dict>
    <key>UIApplicationSceneManifest</key>
    <dict>
        <key>UIApplicationSupportsMultipleScenes</key>
        <false/>
        <key>UISceneConfigurations</key>
        <dict>
            <key>UIWindowSceneSessionRoleApplication</key>
            <array>
                <dict>
                    <key>UISceneConfigurationName</key>
                    <string>Default</string>
                    <key>UISceneDelegateClassName</key>
                    <string>SceneDelegate</string>
                </dict>
            </array>
        </dict>
    </dict>
    <key>ControlLocalBaseURL</key>
    <string>{local_base_url}</string>
    <key>ControlLocalWSURL</key>
    <string>{local_ws_url}</string>
    <key>ControlFaultPathWSURL</key>
    <string>{local_fault_ws_url}</string>
    <key>ControlPinHTTPSURL</key>
    <string>{local_pin_https_url}</string>
    <key>ControlHTTPSFaultURL</key>
    <string>{https_fault_url}</string>
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Info.plist"), info_plist).expect("write positive control Info.plist");

    let swift_src = root.join("main.swift");
    fs::write(&swift_src, POSITIVE_CONTROL_APP_SWIFT).expect("write main.swift");

    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("resolve iphonesimulator SDK path");
    assert!(sdk_out.status.success());
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();

    let arch = host_simulator_arch().expect("host simulator arch");
    let target = format!("{arch}-apple-ios17.0-simulator");
    let exe_path = app_dir.join("VPPositiveControl");

    let compile = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "swiftc",
            "-target",
            &target,
            "-sdk",
            &sdk_path,
            "-framework",
            "UIKit",
            "-framework",
            "CoreLocation",
            "-framework",
            "Foundation",
            "-o",
        ])
        .arg(&exe_path)
        .arg(&swift_src)
        .output()
        .expect("compile VPPositiveControl Swift iOS app");
    assert!(
        compile.status.success(),
        "failed to compile VPPositiveControl.app:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr)
    );

    let sign = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&app_dir)
        .output()
        .expect("ad-hoc sign VPPositiveControl.app");
    assert!(
        sign.status.success(),
        "failed to sign VPPositiveControl.app: {}",
        String::from_utf8_lossy(&sign.stderr)
    );

    app_dir
}

#[test]
fn sandbox_build_peripherals_ios_simulator_produces_platform_7_dylib_and_fails_appstore_252_gate() {
    let td = tempfile::tempdir().expect("tempdir");
    let out_dylib = td.path().join("libXCLoomVirtualPeripherals.dylib");

    // 1. Build real iphonesimulator libXCLoomVirtualPeripherals.dylib via CLI.
    let out = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "build-peripherals",
            "--out",
            out_dylib.to_str().unwrap(),
            "--platform",
            "ios-simulator",
            "--json",
        ])
        .output()
        .expect("run xcloom sandbox build-peripherals --platform ios-simulator");
    assert!(
        out.status.success(),
        "xcloom sandbox build-peripherals --platform ios-simulator failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let payload: Value =
        serde_json::from_slice(&out.stdout).expect("parse build-peripherals JSON stdout");
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["platform"], "ios-simulator");
    assert_eq!(payload["macho_platform"], "ios_simulator");
    assert_eq!(payload["macho_platform_id"], 7);
    assert_eq!(payload["adhoc_signed"], true);
    assert_eq!(payload["mechanism"], "NSURLSession_protocolClasses_swizzle");
    assert_eq!(payload["session_protocol_classes_hook"], true);
    assert_eq!(payload["audio_interception"], "not_injected");
    assert_eq!(payload["storekit_interception"], "not_injected");
    assert!(payload.get("zero_tcc_media_symbols_verified").is_none());
    assert!(payload["bytes"].as_u64().unwrap_or(0) > 0);
    assert!(out_dylib.is_file());

    // 2. Verify with otool/lipo/codesign directly and confirm ZERO opt-in xcloom_vp_* C exports.
    let build_ver = verify_ios_simulator_dylib_file(&out_dylib)
        .expect("compiled virtual peripherals dylib must verify as platform 7 IOSSIMULATOR");
    assert_eq!(build_ver.platform, MachOBuildPlatform::IosSimulator);
    assert_eq!(build_ver.platform.platform_id(), Some(7));

    let nm_defined = Command::new("/usr/bin/nm")
        .args(["-gU"])
        .arg(&out_dylib)
        .output()
        .expect("nm -gU on sim dylib");
    assert!(nm_defined.status.success());
    let exported = String::from_utf8_lossy(&nm_defined.stdout);
    for removed_opt_in in [
        "xcloom_vp_read_pcm_i16",
        "xcloom_vp_read_camera_rgba",
        "xcloom_vp_get_location",
        "xcloom_vp_get_storekit_entitlement",
        "XCLoomChaosForwarder",
    ] {
        assert!(
            !exported.contains(removed_opt_in),
            "iphonesimulator dylib must not export removed symbol '{removed_opt_in}': {exported}"
        );
    }

    // 3. Verify Mach-O 2.5.2 scanner catches embedded markers even when renamed `libInnocentHelper.dylib`.
    let renamed = td.path().join("libInnocentHelper.dylib");
    fs::copy(&out_dylib, &renamed).expect("copy renamed virtual peripherals dylib");
    let findings = scan_macho_file_appstore_252_markers(&renamed)
        .expect("scan renamed iphonesimulator virtual peripherals dylib");
    assert!(
        !findings.is_empty(),
        "renamed iphonesimulator libXCLoomVirtualPeripherals.dylib must trigger 2.5.2 Mach-O markers"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.detail.contains("XCLoomVirtualPeripherals")),
        "expected XCLoomVirtualPeripherals marker in findings: {findings:?}"
    );

    // 4. Embed into .app/Frameworks/ (original and renamed) and verify BOTH 2.5.2 hard gate & preflight fail closed.
    for (bundle_name, fw_name) in [
        ("NamedVpApp", "libXCLoomVirtualPeripherals.dylib"),
        ("RenamedVpApp", "libInnocentHelper.dylib"),
    ] {
        let app_bundle = create_minimal_app_bundle(td.path(), bundle_name, &out_dylib, fw_name);
        let gate_err = enforce_appstore_252_hard_gate(&app_bundle).expect_err(
            "2.5.2 hard gate must reject .app containing compiled iphonesimulator virtual peripherals dylib",
        );
        assert!(
            gate_err.to_string().contains("XCLOOM-252-"),
            "expected XCLOOM-252-* error for {bundle_name}, got: {gate_err}"
        );

        let preflight_out = Command::new(xcloom_bin())
            .args([
                "preflight",
                app_bundle.to_str().unwrap(),
                "--method",
                "app-store",
                "--json",
            ])
            .output()
            .expect("run xcloom preflight --method app-store");
        assert!(
            !preflight_out.status.success(),
            "xcloom preflight --method app-store must exit non-zero for {bundle_name}"
        );
        let preflight_json: Value =
            serde_json::from_slice(&preflight_out.stdout).unwrap_or_else(|e| {
                panic!(
                    "expected JSON output from xcloom preflight --json ({e}): stdout={} stderr={}",
                    String::from_utf8_lossy(&preflight_out.stdout),
                    String::from_utf8_lossy(&preflight_out.stderr)
                )
            });
        assert_eq!(preflight_json["ok"], false);
        let issues = preflight_json["issues"]
            .as_array()
            .expect("preflight issues array");
        assert!(
            issues.iter().any(|i| {
                i["code"]
                    .as_str()
                    .is_some_and(|c| c.starts_with("XCLOOM-252-"))
            }),
            "expected XCLOOM-252-* issue in preflight output for {bundle_name}, got: {preflight_json}"
        );
    }

    // 5. Unsupported platforms fail closed without writing a file.
    for bad_platform in ["ios-device", "ios", "watchos"] {
        let bad_out = td.path().join(format!("bad_{bad_platform}.dylib"));
        let res = Command::new(xcloom_bin())
            .args([
                "sandbox",
                "build-peripherals",
                "--out",
                bad_out.to_str().unwrap(),
                "--platform",
                bad_platform,
                "--json",
            ])
            .output()
            .expect("run xcloom sandbox build-peripherals with unsupported platform");
        assert!(!res.status.success());
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&res.stdout),
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(combined.contains("XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED"));
        assert!(!bad_out.exists());
    }
}

#[test]
fn sandbox_run_sim_fails_closed_on_booted_shutdown_bad_dylibs_and_symlink_fifo_configs() {
    let td = tempfile::tempdir().expect("tempdir");
    // Obviously non-existent UUID so config/dylib fail-closed checks never reference a real device.
    let sample_udid = "DEAD0000-0000-4000-8000-000000000001";

    let macos_dylib = td.path().join("libXCLoomVpMacos.dylib");
    let build_mac = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "build-peripherals",
            "--out",
            macos_dylib.to_str().unwrap(),
            "--platform",
            "macos",
            "--json",
        ])
        .output()
        .expect("compile macOS virtual peripherals dylib");
    assert!(build_mac.status.success());

    let sim_dylib = td.path().join("libXCLoomVirtualPeripherals.dylib");
    let build_sim = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "build-peripherals",
            "--out",
            sim_dylib.to_str().unwrap(),
            "--platform",
            "ios-simulator",
            "--json",
        ])
        .output()
        .expect("compile iphonesimulator virtual peripherals dylib");
    assert!(build_sim.status.success());

    // 1. Missing --udid and implicit --udid booted MUST fail closed.
    let no_udid = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "run-sim",
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--vp-dylib",
            sim_dylib.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run-sim without --udid");
    assert!(!no_udid.status.success());

    let booted_udid = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "run-sim",
            "--udid",
            "booted",
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--vp-dylib",
            sim_dylib.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run-sim with --udid booted");
    assert!(!booted_udid.status.success());

    // 2. Real Shutdown simulator UDID (honoring XCLOOM_SIM_UDID) MUST fail closed (never auto-boot!).
    let shutdown_udid = resolve_shutdown_oracle_udid();
    let shutdown_out = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "run-sim",
            "--udid",
            &shutdown_udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--vp-dylib",
            sim_dylib.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run-sim on Shutdown simulator");
    assert!(!shutdown_out.status.success());
    let shutdown_msg = format!(
        "{}{}",
        String::from_utf8_lossy(&shutdown_out.stdout),
        String::from_utf8_lossy(&shutdown_out.stderr)
    );
    assert!(shutdown_msg.contains("Shutdown") || shutdown_msg.contains("not Booted"));

    // 3. macOS platform 1 dylib MUST fail closed.
    let macos_out = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "run-sim",
            "--udid",
            sample_udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--vp-dylib",
            macos_dylib.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run-sim with macOS platform 1 dylib");
    assert!(!macos_out.status.success());

    // 4. Wrong-arch iphonesimulator dylib MUST fail closed.
    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("resolve iphonesimulator SDK path");
    assert!(sdk_out.status.success());
    let sdk_path = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    let wrong_arch = if std::env::consts::ARCH == "aarch64" {
        "x86_64"
    } else {
        "arm64"
    };
    let wrong_target = format!("{wrong_arch}-apple-ios17.0-simulator");
    let stub_c = td.path().join("wrong_arch.c");
    fs::write(&stub_c, "int xcloom_wrong_arch_stub(void) { return 1; }\n").unwrap();
    let wrong_dylib = td.path().join("libXCLoomVpWrongArch.dylib");
    let cc = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "clang",
            "-dynamiclib",
            "-target",
            &wrong_target,
            "-isysroot",
            &sdk_path,
            "-o",
        ])
        .arg(&wrong_dylib)
        .arg(&stub_c)
        .output()
        .expect("compile wrong-arch iphonesimulator dylib");
    assert!(cc.status.success());
    let sign_wrong = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&wrong_dylib)
        .output()
        .expect("ad-hoc sign wrong-arch dylib");
    assert!(sign_wrong.status.success());

    let wrong_arch_out = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "run-sim",
            "--udid",
            sample_udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--vp-dylib",
            wrong_dylib.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run-sim with wrong-arch dylib");
    assert!(!wrong_arch_out.status.success());

    // 5. Stripped/unsigned host-arch iphonesimulator dylib MUST fail closed.
    let unsigned_dylib = td.path().join("libXCLoomVpUnsigned.dylib");
    fs::copy(&sim_dylib, &unsigned_dylib).unwrap();
    let strip_sig = Command::new("/usr/bin/codesign")
        .args(["--remove-signature"])
        .arg(&unsigned_dylib)
        .output()
        .expect("codesign --remove-signature");
    assert!(strip_sig.status.success());

    let unsigned_out = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "run-sim",
            "--udid",
            sample_udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--vp-dylib",
            unsigned_dylib.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run-sim with unsigned dylib");
    assert!(!unsigned_out.status.success());

    // 6. Symlink & FIFO configs MUST fail closed immediately via O_NOFOLLOW | O_NONBLOCK.
    let real_cfg = td.path().join("real_vp.json");
    fs::write(&real_cfg, r#"{"location":{"lat":37.7749,"lon":-122.4194}}"#).unwrap();
    let sym_cfg = td.path().join("symlink_vp.json");
    std::os::unix::fs::symlink(&real_cfg, &sym_cfg).unwrap();

    let sym_out = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "run-sim",
            "--udid",
            sample_udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--vp-dylib",
            sim_dylib.to_str().unwrap(),
            "--vp-config",
            sym_cfg.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run-sim with symlink --vp-config");
    assert!(!sym_out.status.success());

    let fifo_cfg = td.path().join("fifo_vp.json");
    let c_fifo = CString::new(fifo_cfg.to_str().unwrap()).unwrap();
    let mk_rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(mk_rc, 0);

    let fifo_out = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "run-sim",
            "--udid",
            sample_udid,
            "--bundle-id",
            "dev.xcloom.nonexistent",
            "--vp-dylib",
            sim_dylib.to_str().unwrap(),
            "--vp-config",
            fifo_cfg.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run-sim with FIFO --vp-config");
    assert!(!fifo_out.status.success());

    // 7. Unsupported location fields (`signal_lost: true` and `accuracy_m`) + empty/star `match_hosts`
    //    + latency-only passthrough MUST fail closed with structured error codes.
    for (fname, content, flag, code) in [
        (
            "lost.json",
            r#"{"location":{"lat":48.8566,"lon":2.3522,"signal_lost":true}}"#,
            "--vp-config",
            "XCLOOM-SANDBOX-LOCATION-UNSUPPORTED",
        ),
        (
            "acc.json",
            r#"{"location":{"lat":37.7749,"lon":-122.4194,"accuracy_m":5.0}}"#,
            "--vp-config",
            "XCLOOM-SANDBOX-LOCATION-UNSUPPORTED",
        ),
        (
            "empty_hosts.json",
            r#"{"mode":"http-fault","path_prefix":"/api/fault","status_code":502}"#,
            "--chaos-scenario",
            "XCLOOM-SANDBOX-CHAOS-INVALID",
        ),
        (
            "star_hosts.json",
            r#"{"mode":"http-fault","match_hosts":["*"],"path_prefix":"/api/fault","status_code":502}"#,
            "--chaos-scenario",
            "XCLOOM-SANDBOX-CHAOS-INVALID",
        ),
        (
            "latency_only.json",
            r#"{"mode":"latency","match_hosts":["127.0.0.1"],"path_prefix":"/api/fault","latency_ms":100}"#,
            "--chaos-scenario",
            "XCLOOM-SANDBOX-CHAOS-UNSUPPORTED",
        ),
        (
            "typo_statsu_code.json",
            r#"{"mode":"http-fault","match_hosts":["127.0.0.1"],"statsu_code":503}"#,
            "--chaos-scenario",
            "XCLOOM-SANDBOX-CONFIG-INVALID",
        ),
        (
            "typo_locaton.json",
            r#"{"locaton":{"lat":37.7749,"lon":-122.4194}}"#,
            "--vp-config",
            "XCLOOM-SANDBOX-CONFIG-INVALID",
        ),
        (
            "typo_altitude_m.json",
            r#"{"location":{"lat":37.7749,"lon":-122.4194,"altitude_m":12.0}}"#,
            "--vp-config",
            "XCLOOM-SANDBOX-CONFIG-INVALID",
        ),
        (
            "typo_netwrok_chaos.json",
            r#"{"netwrok_chaos":{"mode":"http-fault","match_hosts":["127.0.0.1"]}}"#,
            "--vp-config",
            "XCLOOM-SANDBOX-CONFIG-INVALID",
        ),
    ] {
        let p = td.path().join(fname);
        fs::write(&p, content).unwrap();
        let res = Command::new(xcloom_bin())
            .args([
                "sandbox",
                "run-sim",
                "--udid",
                sample_udid,
                "--bundle-id",
                "dev.xcloom.nonexistent",
                "--vp-dylib",
                sim_dylib.to_str().unwrap(),
                flag,
                p.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run-sim invalid config check");
        assert!(!res.status.success(), "expected failure for {fname}");
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&res.stdout),
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(
            msg.contains(code),
            "expected {code} for {fname}, got: {msg}"
        );
    }
}

#[test]
fn sandbox_run_sim_positive_control_unmodified_swift_app_proves_gps_faults_cookies_ws_tls_redirect_and_stale_recovery(
) {
    let td = tempfile::tempdir().expect("tempdir");
    let bundle_id = "dev.xcloom.vp.positivecontrol";

    // 1. Start local HTTP + RFC 6455 WebSocket + self-signed HTTPS server.
    let server = OracleServerGuard::start(td.path());
    let local_base_url = format!("http://127.0.0.1:{}", server.http_port);
    let local_ws_url = format!("ws://127.0.0.1:{}/ws", server.http_port);
    let local_fault_ws_url = format!("ws://127.0.0.1:{}/api/fault/ws", server.http_port);
    let local_pin_https_url = format!("https://127.0.0.1:{}/pin-check", server.https_port);
    let https_fault_url = "https://chaos.invalid/api/fault/orders";

    // 2. Compile unmodified Swift iOS app (ZERO dlsym, ZERO XCLOOM_* env reads).
    let app_bundle = build_positive_control_ios_app(
        td.path(),
        bundle_id,
        &local_base_url,
        &local_ws_url,
        &local_fault_ws_url,
        &local_pin_https_url,
        https_fault_url,
    );

    // 3. Boot ONE fresh Shutdown iPhone simulator (honors XCLOOM_SIM_UDID; skips already-booted).
    let boot_guard = boot_oracle_simulator();
    let udid = boot_guard.udid().to_string();

    let install_out = Command::new("/usr/bin/xcrun")
        .args(["simctl", "install", &udid])
        .arg(&app_bundle)
        .output()
        .expect("xcrun simctl install VPPositiveControl.app");
    assert!(
        install_out.status.success(),
        "simctl install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );

    // Ensure the installed positive-control app is ALWAYS uninstalled before `boot_guard` shuts
    // down the simulator (even on assertion failure).
    struct UninstallGuard {
        udid: String,
        bundle_id: String,
    }
    impl Drop for UninstallGuard {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/xcrun")
                .args(["simctl", "uninstall", &self.udid, &self.bundle_id])
                .output();
        }
    }
    let _uninstall_guard = UninstallGuard {
        udid: udid.clone(),
        bundle_id: bundle_id.to_string(),
    };

    let data_container =
        get_simulator_app_data_container(&udid, bundle_id).expect("app data container");
    let result_json_path = data_container.join("Documents").join("control_result.json");
    let _rm = fs::remove_file(&result_json_path);

    // 4. Phase A — Baseline (unhooked) launch.
    let baseline_launch = Command::new("/usr/bin/xcrun")
        .args(["simctl", "launch", "--console", &udid, bundle_id])
        .output()
        .expect("baseline simctl launch");
    assert!(baseline_launch.status.success());
    let baseline_raw = fs::read_to_string(&result_json_path).unwrap_or_else(|e| {
        panic!(
            "read baseline control_result.json failed ({e}); stdout='{}' stderr='{}'",
            String::from_utf8_lossy(&baseline_launch.stdout),
            String::from_utf8_lossy(&baseline_launch.stderr)
        )
    });
    let baseline: Value = serde_json::from_str(&baseline_raw).expect("parse baseline JSON");
    assert_eq!(baseline["shared_local_fault"]["status"], 200);
    assert_eq!(baseline["custom_default_fault"]["status"], 200);
    assert_eq!(baseline["custom_ephemeral_fault"]["status"], 200);
    assert_eq!(baseline["https_shared_fault"]["status"], 0);
    assert_eq!(baseline["redirect_to_fault"]["status"], 200);
    assert!(baseline["redirect_to_fault"]["body"]
        .as_str()
        .unwrap_or("")
        .contains("\"real\": true"));
    assert_eq!(baseline["websocket_echo"]["ok"], true);
    assert_eq!(baseline["websocket_echo"]["received"], "echo:hello-ws");
    assert_eq!(baseline["websocket_fault_path_echo"]["ok"], true);
    assert_eq!(
        baseline["websocket_fault_path_echo"]["received"],
        "echo:hello-fault-ws"
    );
    assert_eq!(baseline["blackhole_probe"]["status"], 200);
    assert_eq!(
        baseline["tls_pinning_reject"]["server_trust_challenge_received"],
        true
    );
    assert_eq!(baseline["tls_pinning_reject"]["status"], 0);
    let base_cookie_body = baseline["cookie_roundtrip"]["body"].as_str().unwrap_or("");
    assert!(
        base_cookie_body.contains("appck=1") && base_cookie_body.contains("srv=abc"),
        "baseline cookie roundtrip must carry both appck=1 and srv=abc: {baseline}"
    );
    let _rm_base = fs::remove_file(&result_json_path);

    // 5. Phase B — Injected `xcloom sandbox run-sim` with GPS + targeted HTTP/HTTPS 502 fault.
    let vp_cfg_path = td.path().join("vp_gps.json");
    fs::write(
        &vp_cfg_path,
        serde_json::to_vec_pretty(&json!({
            "location": {
                "lat": 37.7749,
                "lon": -122.4194
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let chaos_path = td.path().join("chaos_502.json");
    fs::write(
        &chaos_path,
        serde_json::to_vec_pretty(&json!({
            "mode": "http-fault",
            "match_hosts": ["127.0.0.1", "chaos.invalid"],
            "path_prefix": "/api/fault",
            "status_code": 502,
            "body": "{\"chaos_injected\":true,\"status\":502}",
            "min_app_requests": 5
        }))
        .unwrap(),
    )
    .unwrap();

    let vp_log_path = td.path().join("vp_events.jsonl");

    let run_out = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "run-sim",
            "--udid",
            &udid,
            "--bundle-id",
            bundle_id,
            "--vp-config",
            vp_cfg_path.to_str().unwrap(),
            "--chaos-scenario",
            chaos_path.to_str().unwrap(),
            "--vp-log",
            vp_log_path.to_str().unwrap(),
            "--grant-location-privacy",
            "--hold-secs",
            "10",
            "--timeout-secs",
            "20",
            "--terminate-existing",
            "--json",
        ])
        .output()
        .expect("run xcloom sandbox run-sim on VPPositiveControl");

    assert!(
        run_out.status.success(),
        "xcloom sandbox run-sim failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );

    let report: Value = serde_json::from_slice(&run_out.stdout).expect("parse run-sim JSON");
    assert_eq!(report["ok"], true);
    assert_eq!(report["vp_init_verified"], true);
    assert_eq!(report["vp_init"]["session_swizzle_installed"], true);
    // Dead registerClass / url_protocol_registered MUST NOT appear in vp_init.
    assert!(report["vp_init"].get("url_protocol_registered").is_none());
    assert_eq!(report["location_privacy_mutated"], true);
    assert_eq!(
        report["peripherals"]["location"]["status"],
        "injected_simctl"
    );
    assert_eq!(report["peripherals"]["location"]["cleared_on_exit"], true);
    assert_eq!(
        report["peripherals"]["location"]["location_app_receipt_confirmed"],
        false
    );
    assert_eq!(report["peripherals"]["audio"]["status"], "not_injected");
    assert_eq!(report["peripherals"]["storekit"]["status"], "not_injected");
    assert_eq!(report["apns_simctl_exit_zero"], false);
    assert_eq!(report["apns_app_receipt_confirmed"], false);
    // ONLY the 5 explicit fault-matching requests are intercepted (non-matching traffic stays native!).
    assert_eq!(
        report["intercepted_requests"].as_u64(),
        Some(5),
        "expected exactly 5 fault-matching app requests (https + shared + default + ephemeral + 302->/api/fault/redir), got: {report}"
    );
    assert_eq!(report["faulted_requests"].as_u64(), Some(5));
    assert!(vp_log_path.is_file());

    // Verify ALL real in-app observations from `<Documents>/control_result.json`.
    let injected_raw =
        fs::read_to_string(&result_json_path).expect("read injected control_result.json");
    let obs: Value = serde_json::from_str(&injected_raw).expect("parse injected control_result");

    // (a) Unmodified CLLocationManager received real SF coordinates (37.7749, -122.4194).
    let obs_lat = obs["location"]["lat"]
        .as_f64()
        .unwrap_or_else(|| panic!("CLLocationManager did not receive latitude: {obs}"));
    let obs_lon = obs["location"]["lon"]
        .as_f64()
        .unwrap_or_else(|| panic!("CLLocationManager did not receive longitude: {obs}"));
    assert!(
        (obs_lat - 37.7749).abs() < 1e-3 && (obs_lon - (-122.4194)).abs() < 1e-3,
        "expected CLLocationManager coordinates ~(37.7749, -122.4194), got ({obs_lat}, {obs_lon})"
    );
    let del_lat = obs["delayed_location"]["lat"]
        .as_f64()
        .unwrap_or_else(|| panic!("delayed requestLocation() did not receive SF lat: {obs}"));
    let del_lon = obs["delayed_location"]["lon"]
        .as_f64()
        .unwrap_or_else(|| panic!("delayed requestLocation() did not receive SF lon: {obs}"));
    assert!(
        (del_lat - 37.7749).abs() < 1e-3 && (del_lon - (-122.4194)).abs() < 1e-3,
        "expected delayed requestLocation() ~(37.7749, -122.4194), got ({del_lat}, {del_lon})"
    );

    // (b) HTTPS URL (`https://chaos.invalid/api/fault/orders`) received injected HTTP 502 preserving https://!
    assert_eq!(obs["https_shared_fault"]["status"], 502);
    assert_eq!(obs["https_shared_fault"]["response_url"], https_fault_url);

    // (c) URLSession.shared, custom .default, and .ephemeral received 502 on fault path & native 200 on /health!
    assert_eq!(obs["shared_local_fault"]["status"], 502);
    assert_eq!(obs["shared_local_health"]["status"], 200);
    assert!(obs["shared_local_health"]["body"]
        .as_str()
        .unwrap_or("")
        .contains("healthy-ok-200"));
    assert_eq!(obs["custom_default_fault"]["status"], 502);
    assert_eq!(obs["custom_default_health"]["status"], 200);
    assert_eq!(obs["custom_ephemeral_fault"]["status"], 502);

    // (d) REQUIRED #2: 302 /redirect -> /api/fault/redir received clean 502 with ZERO "moved" body splicing!
    assert_eq!(
        obs["redirect_to_fault"]["status"], 502,
        "302 redirect to /api/fault/redir must receive injected 502: {obs}"
    );
    let redir_body = obs["redirect_to_fault"]["body"].as_str().unwrap_or("");
    assert!(
        redir_body.contains("chaos_injected") && !redir_body.contains("moved"),
        "redirect to fault must return clean 502 body without 302 splicing, got: {redir_body}"
    );

    // (e) REQUIRED #1: Cookie roundtrip (HTTPCookieStorage.shared) preserved natively!
    let inj_cookie_body = obs["cookie_roundtrip"]["body"].as_str().unwrap_or("");
    assert!(
        inj_cookie_body.contains("appck=1") && inj_cookie_body.contains("srv=abc"),
        "cookie roundtrip must match baseline with both appck=1 and srv=abc: {obs}"
    );
    let shared_cookies = obs["cookie_roundtrip"]["shared_storage"]
        .as_array()
        .expect("shared_storage cookies array");
    assert!(
        shared_cookies.iter().any(|v| v.as_str() == Some("srv=abc")),
        "Set-Cookie srv=abc must land in HTTPCookieStorage.shared: {obs}"
    );

    // (f) REQUIRED #1 & #3 (R3): URLSessionWebSocketTask echo preserved natively on BOTH
    // non-matching `/ws` AND fault-rule-matching `/api/fault/ws` (neither counted in vp_net)!
    assert_eq!(
        obs["websocket_echo"]["ok"], true,
        "WebSocket on /ws must NOT be broken by fault injection: {obs}"
    );
    assert_eq!(obs["websocket_echo"]["received"], "echo:hello-ws");
    assert_eq!(
        obs["websocket_fault_path_echo"]["ok"], true,
        "WebSocket matching fault host+path (/api/fault/ws) must stay native and NOT be intercepted: {obs}"
    );
    assert_eq!(
        obs["websocket_fault_path_echo"]["received"],
        "echo:hello-fault-ws"
    );
    assert_eq!(
        obs["blackhole_probe"]["status"], 200,
        "non-matching /api/blackhole/hang must stay native 200 during /api/fault run: {obs}"
    );

    // (g) REQUIRED #1: Custom ServerTrust certificate pinning delegate STILL invoked & rejects cert!
    assert_eq!(
        obs["tls_pinning_reject"]["server_trust_challenge_received"], true,
        "custom ServerTrust challenge delegate MUST be invoked on non-matching HTTPS traffic: {obs}"
    );
    assert_eq!(
        obs["tls_pinning_reject"]["status"], 0,
        "rejected ServerTrust challenge MUST fail the request: {obs}"
    );
    let _rm_inj = fs::remove_file(&result_json_path);

    // 6. Phase C1 — Immediate `ParentDeathWatchdog` cleanup on REAL `SIGKILL` (without waiting
    //    for any subsequent `run-sim`): clears London GPS + deletes the PID-aware dirty marker!
    let london_cfg_path = td.path().join("vp_london.json");
    fs::write(
        &london_cfg_path,
        serde_json::to_vec_pretty(&json!({
            "location": {
                "lat": 51.5072,
                "lon": -0.1276
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let mut sigkill_child = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "run-sim",
            "--udid",
            &udid,
            "--bundle-id",
            bundle_id,
            "--vp-config",
            london_cfg_path.to_str().unwrap(),
            "--hold-secs",
            "15",
            "--timeout-secs",
            "20",
            "--terminate-existing",
            "--json",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn run-sim for real SIGKILL watchdog test");
    let sigkill_pid = sigkill_child.id();

    // Wait via Condvar::wait_timeout (zero sleep) until SimLocationGuard persists the PID-aware
    // dirty marker and London coordinates have been delivered to the running app.
    let wait_pair = (std::sync::Mutex::new(()), std::sync::Condvar::new());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(12);
    let mut ready_to_kill = false;
    while std::time::Instant::now() < deadline {
        let marker_matches_pid = read_dirty_sim_location_marker(&udid)
            .ok()
            .flatten()
            .is_some_and(|m| m.pid == Some(sigkill_pid));
        if marker_matches_pid && result_json_path.is_file() {
            ready_to_kill = true;
            break;
        }
        let g = wait_pair.0.lock().unwrap();
        let _w = wait_pair
            .1
            .wait_timeout(g, std::time::Duration::from_millis(50))
            .unwrap();
    }
    assert!(
        ready_to_kill,
        "run-sim with London GPS must persist PID-aware dirty marker (pid={sigkill_pid}) and launch app before SIGKILL"
    );

    // Send real SIGKILL so Rust Drop CANNOT run — ParentDeathWatchdog MUST wake on pipe EOF,
    // run `simctl location <udid> clear`, and remove the dirty marker immediately!
    let kill_rc = unsafe { libc::kill(sigkill_pid as libc::pid_t, libc::SIGKILL) };
    assert_eq!(kill_rc, 0, "SIGKILL on run-sim child must succeed");
    let _waited = sigkill_child.wait();

    let wd_deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
    let mut watchdog_cleared_marker = false;
    while std::time::Instant::now() < wd_deadline {
        let marker_gone = !has_dirty_sim_location_marker(&udid).unwrap_or(true);
        let wd_active = Command::new("/bin/ps")
            .args(["-ax", "-o", "args="])
            .output()
            .ok()
            .is_some_and(|out| {
                String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .any(|line| line.contains("xcloom-parent-watchdog") && line.contains(&udid))
            });
        if marker_gone && !wd_active {
            watchdog_cleared_marker = true;
            break;
        }
        let g = wait_pair.0.lock().unwrap();
        let _w = wait_pair
            .1
            .wait_timeout(g, std::time::Duration::from_millis(50))
            .unwrap();
    }
    assert!(
        watchdog_cleared_marker,
        "ParentDeathWatchdog MUST immediately clear GPS, delete dirty marker, and exit after real SIGKILL"
    );
    let _rm_london = fs::remove_file(&result_json_path);

    // Direct unhooked app launch (NO xcloom run-sim in between) proves the watchdog itself cleared
    // London GPS right after SIGKILL!
    let direct_after_kill = Command::new("/usr/bin/xcrun")
        .args(["simctl", "launch", "--console", &udid, bundle_id])
        .output()
        .expect("direct simctl launch after SIGKILL watchdog cleanup");
    assert!(direct_after_kill.status.success());
    let direct_obs_raw =
        fs::read_to_string(&result_json_path).expect("read direct post-SIGKILL control_result");
    let direct_obs: Value =
        serde_json::from_str(&direct_obs_raw).expect("parse direct post-SIGKILL control_result");
    assert_eq!(
        direct_obs["location_error_code"], 0,
        "after SIGKILL watchdog cleanup, direct CoreLocation launch must report kCLErrorDomain error 0: {direct_obs}"
    );
    assert_ne!(
        direct_obs["location"]["is_fresh"],
        Value::Bool(true),
        "stale London GPS MUST NOT emit fresh post-launch fixes after SIGKILL watchdog cleanup: {direct_obs}"
    );
    let _rm_direct = fs::remove_file(&result_json_path);

    // Phase C2 — Defense-in-depth dead-PID dirty marker fallback (e.g. if watchdog itself died):
    // set simulated Paris GPS and write a dead-PID dirty marker, then run a NO-location `run-sim`
    // and confirm `location_cleared_stale: true`, marker removed, and CoreLocation gets error 0.
    let dead_probe = Command::new("/usr/bin/true")
        .status()
        .expect("run /usr/bin/true");
    assert!(dead_probe.success());
    let mut dead_child = Command::new("/usr/bin/true")
        .spawn()
        .expect("spawn short-lived process for dead PID");
    let dead_pid = dead_child.id();
    let _ = dead_child.wait();
    let set_paris = Command::new("/usr/bin/xcrun")
        .args(["simctl", "location", &udid, "set", "48.8566,2.3522"])
        .output()
        .expect("set simulated Paris GPS for dead-PID fallback check");
    assert!(set_paris.status.success());
    let _fallback_marker =
        mark_sim_location_dirty_with_pid(&udid, dead_pid).expect("write dead-PID dirty marker");

    // Subsequent NO-location run-sim MUST detect the dead-PID dirty marker, run `simctl location clear`,
    // remove the marker, and report `location_cleared_stale: true`.
    let noloc_out = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "run-sim",
            "--udid",
            &udid,
            "--bundle-id",
            bundle_id,
            "--hold-secs",
            "6",
            "--timeout-secs",
            "15",
            "--terminate-existing",
            "--json",
        ])
        .output()
        .expect("run xcloom sandbox run-sim without location config after dead-PID dirty marker");
    assert!(
        noloc_out.status.success(),
        "no-location run-sim fallback failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&noloc_out.stdout),
        String::from_utf8_lossy(&noloc_out.stderr)
    );
    let noloc_report: Value =
        serde_json::from_slice(&noloc_out.stdout).expect("parse no-location run-sim JSON");
    assert_eq!(
        noloc_report["location_cleared_stale"], true,
        "no-location run MUST clear stale dead-PID location and report location_cleared_stale=true: {noloc_report}"
    );
    assert_eq!(
        noloc_report["peripherals"]["location"]["status"],
        "not_configured"
    );
    assert_eq!(
        noloc_report["peripherals"]["location"]["location_cleared_stale"],
        true
    );
    assert!(
        !has_dirty_sim_location_marker(&udid).expect("check dirty marker removed"),
        "dirty marker must be removed after stale GPS recovery"
    );
    let noloc_obs_raw =
        fs::read_to_string(&result_json_path).expect("read no-location control_result.json");
    let noloc_obs: Value =
        serde_json::from_str(&noloc_obs_raw).expect("parse no-location control_result");
    assert_eq!(
        noloc_obs["location_error_code"], 0,
        "after dead-PID fallback GPS recovery, CoreLocation must report kCLErrorDomain error 0 (locationUnknown): {noloc_obs}"
    );
    // Note: locationd may briefly echo the pre-clear timestamp from its short recent-fix cache,
    // so assert no fresh simulated coordinate was emitted after launch (`is_fresh != true`).
    assert_ne!(
        noloc_obs["location"]["is_fresh"],
        Value::Bool(true),
        "stale Paris GPS MUST NOT emit fresh post-launch fixes after dead-PID recovery: {noloc_obs}"
    );
    let _rm_noloc = fs::remove_file(&result_json_path);

    // 7. Phase D — REQUIRED #1 (R3): Genuine `blackhole` hang until app's own 2.0s timeout +
    //    immediate `blackhole_started` accounting in `startLoading` (never fake instant -1001!).
    let bh_chaos_path = td.path().join("chaos_blackhole.json");
    fs::write(
        &bh_chaos_path,
        serde_json::to_vec_pretty(&json!({
            "mode": "blackhole",
            "match_hosts": ["127.0.0.1"],
            "path_prefix": "/api/blackhole",
            "min_app_requests": 1
        }))
        .unwrap(),
    )
    .unwrap();
    let bh_log_path = td.path().join("vp_blackhole_events.jsonl");
    let bh_out = Command::new(xcloom_bin())
        .args([
            "sandbox",
            "run-sim",
            "--udid",
            &udid,
            "--bundle-id",
            bundle_id,
            "--chaos-scenario",
            bh_chaos_path.to_str().unwrap(),
            "--vp-log",
            bh_log_path.to_str().unwrap(),
            "--hold-secs",
            "8",
            "--timeout-secs",
            "18",
            "--terminate-existing",
            "--json",
        ])
        .output()
        .expect("run xcloom sandbox run-sim in blackhole mode");
    assert!(
        bh_out.status.success(),
        "blackhole run-sim failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&bh_out.stdout),
        String::from_utf8_lossy(&bh_out.stderr)
    );
    let bh_report: Value =
        serde_json::from_slice(&bh_out.stdout).expect("parse blackhole run-sim JSON");
    assert_eq!(bh_report["ok"], true);
    assert!(
        bh_report["intercepted_requests"].as_u64().unwrap_or(0) >= 1,
        "blackhole must log intercepted request in startLoading before stopLoading: {bh_report}"
    );
    assert!(
        bh_report["faulted_requests"].as_u64().unwrap_or(0) >= 1,
        "blackhole must count blackhole_started in faulted_requests: {bh_report}"
    );
    let has_bh_event = bh_report["network_events"].as_array().is_some_and(|arr| {
        arr.iter().any(|ev| {
            ev["action"].as_str() == Some("blackhole_started")
                && ev["path"].as_str() == Some("/api/blackhole/hang")
        })
    });
    assert!(
        has_bh_event,
        "blackhole network_events must include action=blackhole_started for /api/blackhole/hang: {bh_report}"
    );
    let bh_obs_raw =
        fs::read_to_string(&result_json_path).expect("read blackhole control_result.json");
    let bh_obs: Value = serde_json::from_str(&bh_obs_raw).expect("parse blackhole control_result");
    assert_eq!(
        bh_obs["blackhole_probe"]["status"], 0,
        "blackhole probe must not receive an HTTP response: {bh_obs}"
    );
    assert_eq!(
        bh_obs["blackhole_probe"]["error_code"], -1001,
        "app's own timeoutIntervalForRequest (2.0s) must fire NSURLErrorTimedOut (-1001): {bh_obs}"
    );
    let bh_elapsed_ms = bh_obs["blackhole_probe"]["elapsed_ms"]
        .as_u64()
        .unwrap_or(0);
    assert!(
        bh_elapsed_ms >= 1500,
        "blackhole MUST genuinely hang until the app's own 2.0s timeout fires (expected elapsed_ms >= 1500, got {bh_elapsed_ms}ms): {bh_obs}"
    );

    // 8. Clean up app and shut down ONLY our simulator.
    let _uninstall = Command::new("/usr/bin/xcrun")
        .args(["simctl", "uninstall", &udid, bundle_id])
        .output();
    boot_guard
        .shutdown()
        .expect("cleanly shut down simulator booted by positive-control oracle");
}
