use anyhow::Result;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

fn hot_agent_token_registry() -> &'static Mutex<HashMap<u16, String>> {
    static REGISTRY: OnceLock<Mutex<HashMap<u16, String>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Record the per-session bearer token injected into a `libXCLoomHotAgent.dylib` listening on `port`.
pub fn register_hot_agent_token(port: u16, token: &str) {
    let trimmed = token.trim();
    if port == 0 || trimmed.is_empty() {
        return;
    }
    if let Ok(mut map) = hot_agent_token_registry().lock() {
        map.insert(port, trimmed.to_string());
    }
}

/// Remove any registered bearer token for `port` when its host shuts down.
pub fn unregister_hot_agent_token(port: u16) {
    if port == 0 {
        return;
    }
    if let Ok(mut map) = hot_agent_token_registry().lock() {
        map.remove(&port);
    }
}

/// Look up an explicitly registered in-process bearer token for `port`.
pub fn lookup_hot_agent_token(port: u16) -> Option<String> {
    if port == 0 {
        return None;
    }
    hot_agent_token_registry()
        .lock()
        .ok()
        .and_then(|map| map.get(&port).cloned())
}

/// Resolve the bearer token for a `libXCLoomHotAgent.dylib` listening on `port`:
/// 1. In-process registry populated when XCLoom spawned the host
/// 2. `XCLOOM_RUNNER_TOKEN` environment variable
/// 3. `xcloom_hot_agent.json` discovery file in `TMPDIR` whose `"port"` matches `port`.
pub fn resolve_hot_agent_token(port: u16) -> Option<String> {
    if let Some(tok) = lookup_hot_agent_token(port) {
        return Some(tok);
    }
    if let Ok(raw) = std::env::var("XCLOOM_RUNNER_TOKEN") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let disc_path = std::env::temp_dir().join("xcloom_hot_agent.json");
    if let Ok(raw) = std::fs::read(&disc_path)
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw)
    {
        let matches_port = val
            .get("port")
            .and_then(|v| v.as_u64())
            .is_some_and(|p| p == u64::from(port));
        if matches_port
            && let Some(tok) = val
                .get("token")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            return Some(tok.to_string());
        }
    }
    None
}

/// Self-contained offscreen Swift HTTP/1.1 loopback control server (`XCLOOM_HOT_PORT` / `XCLOOM_NODE_PORT`,
/// bound strictly to `127.0.0.1`) for macOS (`AppKit`) and iOS (`UIKit`).
/// Fail-closed: refuses to bind unless `XCLOOM_RUNNER_TOKEN` is set and non-empty.
/// Enforces loopback `Host`, rejects browser `Origin` headers (DNS rebinding & CSRF protection),
/// requires constant-time `Authorization: Bearer <token>` or `X-XCLoom-Runner-Token`, and enforces
/// `Content-Type: application/json` on mutating endpoints (`POST /reload`, `POST /act`).
pub const XCLOOM_HOT_AGENT_SWIFT: &str = r#"
import Foundation
import Darwin
#if os(macOS)
import AppKit
#elseif canImport(UIKit)
import UIKit
#endif

@_cdecl("xcloom_hot_agent_start_on_port")
public func xcloomHotAgentStartOnPort(_ port: UInt16) {
    XCLoomHotAgent.shared.start(port: port)
}

public final class XCLoomHotAgent: @unchecked Sendable {
    public static let shared = XCLoomHotAgent()
    public static let reloadedNotification = Notification.Name("XCLoomHotReloaded")
    private let startLock = NSLock()
    private var patchGen: Int = 0
    private var lastReboundSwift: Int = 0
    private var lastReboundObjc: Int = 0
    private var started = false
    private var boundListenPort: UInt16 = 0
    private var configuredToken: String = ""

    public var listeningPort: UInt16 {
        startLock.lock()
        defer { startLock.unlock() }
        return boundListenPort
    }

    public func startIfConfigured() {
        let env = ProcessInfo.processInfo.environment
        let raw = (env["XCLOOM_HOT_PORT"] ?? env["XCLOOM_NODE_PORT"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty, let port = UInt16(raw) else { return }
        start(port: port)
    }

    public func start(port: UInt16) {
        let env = ProcessInfo.processInfo.environment
        let token = (env["XCLOOM_RUNNER_TOKEN"] ?? env["SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !token.isEmpty else {
            NSLog("[XCLoomHotAgent] refusing to bind loopback listener without non-empty XCLOOM_RUNNER_TOKEN")
            return
        }

        startLock.lock()
        if started {
            startLock.unlock()
            return
        }
        started = true
        configuredToken = token
        startLock.unlock()

        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            startLock.lock()
            started = false
            configuredToken = ""
            startLock.unlock()
            return
        }
        var yes: Int32 = 1
        if port > 0 {
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        }
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRc == 0, listen(fd, 16) == 0 else {
            close(fd)
            startLock.lock()
            started = false
            configuredToken = ""
            startLock.unlock()
            return
        }

        var actualPort: UInt16 = port
        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRc = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &boundLen)
            }
        }
        if nameRc == 0 {
            actualPort = UInt16(bigEndian: boundAddr.sin_port)
        }
        startLock.lock()
        boundListenPort = actualPort
        startLock.unlock()

        writeHotAgentDiscovery(boundPort: actualPort, token: token)
        notifyReadyListenerIfRequested(boundPort: actualPort)

        Thread.detachNewThread { [weak self] in
            self?.acceptLoop(listenFd: fd)
        }
    }

    private func writeHotAgentDiscovery(boundPort: UInt16, token: String) {
        guard boundPort > 0 else { return }
        let info: [String: Any] = [
            "pid": Int(ProcessInfo.processInfo.processIdentifier),
            "port": Int(boundPort),
            "bundle_id": Bundle.main.bundleIdentifier ?? "",
            "agent": "xcloom_hot_agent",
            "token": token
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: info, options: []) else { return }
        let envTmp = (ProcessInfo.processInfo.environment["TMPDIR"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let dir = (envTmp.isEmpty ? NSTemporaryDirectory() : envTmp) as NSString
        let dstPath = dir.appendingPathComponent("xcloom_hot_agent.json")
        let tmpPath = dir.appendingPathComponent("xcloom_hot_agent.json.tmp.\(ProcessInfo.processInfo.processIdentifier)")
        let outFd = open(tmpPath, O_WRONLY | O_CREAT | O_TRUNC, mode_t(0o600))
        if outFd >= 0 {
            _ = fchmod(outFd, mode_t(0o600))
            data.withUnsafeBytes { rawBuf in
                if let base = rawBuf.baseAddress, data.count > 0 {
                    var offset = 0
                    while offset < data.count {
                        let written = write(outFd, base.advanced(by: offset), data.count - offset)
                        if written <= 0 { break }
                        offset += written
                    }
                }
            }
            close(outFd)
            _ = rename(tmpPath, dstPath)
        }
    }

    private func notifyReadyListenerIfRequested(boundPort: UInt16) {
        guard let rawReady = ProcessInfo.processInfo.environment["XCLOOM_HOT_READY_PORT"],
              let readyPort = UInt16(rawReady), readyPort > 0 else { return }
        let s = socket(AF_INET, SOCK_STREAM, 0)
        guard s >= 0 else { return }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = readyPort.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc == 0 {
            let msg = Array("READY \(boundPort)\n".utf8)
            msg.withUnsafeBytes { ptr in
                if let base = ptr.baseAddress {
                    _ = write(s, base, ptr.count)
                }
            }
        }
        close(s)
    }

    private func constantTimeEquals(_ a: String, _ b: String) -> Bool {
        let ab = Array(a.utf8)
        let bb = Array(b.utf8)
        if ab.count != bb.count { return false }
        var diff: UInt8 = 0
        for i in 0..<ab.count {
            diff |= ab[i] ^ bb[i]
        }
        return diff == 0
    }

    private func parseHttpHeaders(_ head: String) -> (headers: [String: String], hasOrigin: Bool, duplicateHost: Bool) {
        var headers: [String: String] = [:]
        var hasOrigin = false
        var duplicateHost = false
        let lines = head.components(separatedBy: "\r\n")
        if lines.count <= 1 {
            return (headers, false, false)
        }
        for line in lines.dropFirst() {
            if line.isEmpty { continue }
            let parts = line.split(separator: ":", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces).lowercased()
            let val = parts[1].trimmingCharacters(in: .whitespaces)
            if key == "origin" {
                hasOrigin = true
            }
            if key == "host", let existing = headers["host"], existing.lowercased() != val.lowercased() {
                duplicateHost = true
            }
            headers[key] = val
        }
        return (headers, hasOrigin, duplicateHost)
    }

    private func extractRequestToken(headers: [String: String]) -> String {
        if let auth = headers["authorization"]?.trimmingCharacters(in: .whitespaces),
           auth.count > 7,
           auth.prefix(7).lowercased() == "bearer " {
            let bearer = String(auth.dropFirst(7)).trimmingCharacters(in: .whitespaces)
            if !bearer.isEmpty {
                return bearer
            }
        }
        if let runnerHdr = headers["x-xcloom-runner-token"]?.trimmingCharacters(in: .whitespaces),
           !runnerHdr.isEmpty {
            return runnerHdr
        }
        return (headers["x-xcloom-token"] ?? "").trimmingCharacters(in: .whitespaces)
    }

    private func validateOriginAndHost(headers: [String: String], hasOrigin: Bool, duplicateHost: Bool) -> (code: String, detail: String)? {
        if hasOrigin || headers["origin"] != nil {
            return ("forbidden_origin", "Origin header is not allowed on loopback control plane")
        }
        if duplicateHost {
            return ("forbidden_host", "Duplicate conflicting Host headers are not allowed")
        }
        guard let rawHost = headers["host"]?.trimmingCharacters(in: .whitespaces).lowercased(),
              !rawHost.isEmpty else {
            return ("forbidden_host", "Host header is required")
        }
        startLock.lock()
        let port = boundListenPort
        startLock.unlock()
        let allowed = [
            "127.0.0.1:\(port)",
            "localhost:\(port)",
            "[::1]:\(port)"
        ]
        guard allowed.contains(rawHost) else {
            return ("forbidden_host", "Host header must match loopback listener 127.0.0.1:\(port) or localhost:\(port)")
        }
        return nil
    }

    private func isAuthorized(headers: [String: String]) -> Bool {
        startLock.lock()
        let expected = configuredToken
        startLock.unlock()
        guard !expected.isEmpty else { return false }
        let provided = extractRequestToken(headers: headers)
        guard !provided.isEmpty else { return false }
        return constantTimeEquals(provided, expected)
    }

    private func isJsonContentType(headers: [String: String]) -> Bool {
        guard let raw = headers["content-type"] else { return false }
        let mediaType = raw.split(separator: ";", maxSplits: 1).first?
            .trimmingCharacters(in: .whitespaces)
            .lowercased() ?? ""
        return mediaType == "application/json"
    }

    private func currentRssBytes() -> UInt64 {
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
            }
        }
        return kr == KERN_SUCCESS ? UInt64(info.resident_size) : 0
    }

    private func acceptLoop(listenFd: Int32) {
        while true {
            let client = accept(listenFd, nil, nil)
            if client < 0 { continue }
            handleClient(client)
            close(client)
        }
    }

    private enum ParsedHttpRead {
        case ok(head: String, body: Data)
        case payloadTooLarge(limitBytes: Int)
        case invalid
    }

    private static let defaultMaxBodyBytes = 32 * 1024 * 1024
    private static let maxResourceBodyBytes = XCLoomResourcePatchConstants.maxBundleBytes

    private func readFullHttpRequest(_ fd: Int32) -> ParsedHttpRead {
        let maxHeaderBytes = 64 * 1024
        var raw: [UInt8] = []
        raw.reserveCapacity(4096)
        var chunk = [UInt8](repeating: 0, count: 16384)
        let sep: [UInt8] = [13, 10, 13, 10]
        var bodyStart: Int? = nil
        var expectedBodyLen = 0
        var activeMaxBodyBytes = Self.defaultMaxBodyBytes

        while true {
            let n = read(fd, &chunk, chunk.count)
            if n <= 0 { break }
            raw.append(contentsOf: chunk[0..<n])

            if bodyStart == nil {
                if raw.count >= 4 {
                    for i in 0...(raw.count - 4) {
                        if raw[i] == sep[0] && raw[i + 1] == sep[1] && raw[i + 2] == sep[2] && raw[i + 3] == sep[3] {
                            bodyStart = i + 4
                            let headStr = String(decoding: raw[0..<i], as: UTF8.self)
                            let lines = headStr.components(separatedBy: "\r\n")
                            let reqPath = lines.first?.split(separator: " ").dropFirst().first
                                .map { String($0).split(separator: "?", maxSplits: 1).first.map(String.init) ?? String($0) }
                                ?? ""
                            activeMaxBodyBytes = (reqPath == "/reload_resources")
                                ? Self.maxResourceBodyBytes
                                : Self.defaultMaxBodyBytes
                            for line in lines.dropFirst() {
                                let parts = line.split(separator: ":", maxSplits: 1)
                                if parts.count == 2 && parts[0].trimmingCharacters(in: .whitespaces).lowercased() == "content-length" {
                                    let val = parts[1].trimmingCharacters(in: .whitespaces)
                                    guard let parsed = UInt64(val) else {
                                        return .invalid
                                    }
                                    if parsed > UInt64(activeMaxBodyBytes) {
                                        return .payloadTooLarge(limitBytes: activeMaxBodyBytes)
                                    }
                                    expectedBodyLen = Int(parsed)
                                }
                            }
                            break
                        }
                    }
                }
                if bodyStart == nil && raw.count > maxHeaderBytes {
                    return .invalid
                }
            }

            if let bs = bodyStart {
                let receivedBody = raw.count - bs
                if receivedBody > activeMaxBodyBytes {
                    return .payloadTooLarge(limitBytes: activeMaxBodyBytes)
                }
                if receivedBody >= expectedBodyLen {
                    break
                }
            }
        }

        guard let bs = bodyStart else { return .invalid }
        let headStr = String(decoding: raw[0..<(bs - 4)], as: UTF8.self)
        let receivedBody = raw.count - bs
        if receivedBody > activeMaxBodyBytes {
            return .payloadTooLarge(limitBytes: activeMaxBodyBytes)
        }
        let sliceEnd = expectedBodyLen > 0 ? min(raw.count, bs + expectedBodyLen) : raw.count
        return .ok(head: headStr, body: Data(raw[bs..<sliceEnd]))
    }

    private func parseCoordTarget(_ rawTarget: String?) -> (Double, Double)? {
        guard var t = rawTarget?.trimmingCharacters(in: .whitespaces), !t.isEmpty else { return nil }
        if t.hasPrefix("@(") && t.hasSuffix(")") {
            t = String(t.dropFirst(2).dropLast())
        } else if t.hasPrefix("(") && t.hasSuffix(")") {
            t = String(t.dropFirst().dropLast())
        } else if t.hasPrefix("@e") {
            return nil
        }
        let comps = t.split(separator: ",")
        guard comps.count == 2,
              let x = Double(comps[0].trimmingCharacters(in: .whitespaces)),
              let y = Double(comps[1].trimmingCharacters(in: .whitespaces)) else {
            return nil
        }
        return (x, y)
    }

    private func handleClient(_ fd: Int32) {
        let req: (head: String, body: Data)
        switch readFullHttpRequest(fd) {
        case .ok(let head, let body):
            req = (head, body)
        case .payloadTooLarge(let limitBytes):
            let limitMiB = limitBytes / (1024 * 1024)
            writeJson(fd, status: "413 Payload Too Large", obj: [
                "ok": false,
                "code": "payload_too_large",
                "error": "Content-Length exceeds \(limitMiB) MiB limit"
            ])
            return
        case .invalid:
            return
        }
        let reqLine = req.head.components(separatedBy: "\r\n").first ?? ""
        let tokens = reqLine.split(separator: " ")
        guard tokens.count >= 2 else { return }
        let method = String(tokens[0])
        let rawPath = String(tokens[1])
        let path = rawPath.split(separator: "?", maxSplits: 1).first.map(String.init) ?? rawPath
        let (headers, hasOrigin, duplicateHost) = parseHttpHeaders(req.head)

        if let originHostErr = validateOriginAndHost(headers: headers, hasOrigin: hasOrigin, duplicateHost: duplicateHost) {
            writeJson(fd, status: "403 Forbidden", obj: [
                "ok": false,
                "code": originHostErr.code,
                "error": originHostErr.detail
            ])
            return
        }

        if !isAuthorized(headers: headers) {
            writeJson(fd, status: "401 Unauthorized", obj: [
                "ok": false,
                "code": "unauthorized",
                "error": "missing or invalid runner token"
            ])
            return
        }

        switch (method, path) {
        case ("GET", "/status"), ("GET", "/health"):
            let payload: [String: Any] = [
                "ok": true,
                "pid": ProcessInfo.processInfo.processIdentifier,
                "rss_bytes": currentRssBytes(),
                "patch_gen": patchGen,
                "rebound_swift": lastReboundSwift,
                "rebound_objc": lastReboundObjc,
                "rebound_symbols": lastReboundSwift + lastReboundObjc
            ]
            writeJson(fd, status: "200 OK", obj: payload)

        case ("POST", "/reload"):
            guard isJsonContentType(headers: headers) else {
                writeJson(fd, status: "415 Unsupported Media Type", obj: [
                    "ok": false,
                    "code": "unsupported_media_type",
                    "error": "Content-Type must be application/json"
                ])
                return
            }
            guard let json = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any],
                  let dylib = json["dylib"] as? String else {
                writeJson(fd, status: "400 Bad Request", obj: ["ok": false, "error": "missing dylib"])
                return
            }
            var errMsg: String?
            var inProcReloadMs: Double = 0.0
            var invalidatedHostingViews: Int = 0
            DispatchQueue.main.sync {
                let t0 = CFAbsoluteTimeGetCurrent()
                guard let handle = dlopen(dylib, RTLD_NOW) else {
                    errMsg = String(cString: dlerror())
                    return
                }
                typealias ReboundCountFn = @convention(c) () -> Int
                var swiftCnt = 0
                var objcCnt = 0
                if let sym = dlsym(handle, "xcloom_last_rebound_swift_count") {
                    let fn = unsafeBitCast(sym, to: ReboundCountFn.self)
                    swiftCnt = max(0, fn())
                }
                if let sym = dlsym(handle, "xcloom_last_rebound_objc_count") {
                    let fn = unsafeBitCast(sym, to: ReboundCountFn.self)
                    objcCnt = max(0, fn())
                }
                self.lastReboundSwift = swiftCnt
                self.lastReboundObjc = objcCnt
                self.patchGen += 1
                NotificationCenter.default.post(name: Self.reloadedNotification, object: nil)
                invalidatedHostingViews = self.invalidateSwiftUIViewGraphsOnMain()
                #if os(macOS)
                for win in NSApplication.shared.windows {
                    win.contentView?.needsLayout = true
                    win.contentView?.layoutSubtreeIfNeeded()
                    win.contentView?.needsDisplay = true
                }
                #elseif canImport(UIKit)
                for scene in UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }) {
                    for win in scene.windows {
                        win.setNeedsLayout()
                        win.layoutIfNeeded()
                        win.rootViewController?.view.setNeedsLayout()
                        win.rootViewController?.view.layoutIfNeeded()
                        win.rootViewController?.view.setNeedsDisplay()
                    }
                }
                #endif
                inProcReloadMs = max(0.0, (CFAbsoluteTimeGetCurrent() - t0) * 1000.0)
            }
            if let err = errMsg {
                writeJson(fd, status: "500 Internal Server Error", obj: ["ok": false, "error": err])
            } else {
                writeJson(fd, status: "200 OK", obj: [
                    "ok": true,
                    "pid": ProcessInfo.processInfo.processIdentifier,
                    "rss_bytes": currentRssBytes(),
                    "patch_gen": patchGen,
                    "reload_ms": inProcReloadMs,
                    "rebound_swift": lastReboundSwift,
                    "rebound_objc": lastReboundObjc,
                    "rebound_symbols": lastReboundSwift + lastReboundObjc,
                    "invalidated_hosting_views": invalidatedHostingViews
                ])
            }

        case ("POST", "/reload_resources"):
            let ct = headers["content-type"]?.split(separator: ";", maxSplits: 1).first?
                .trimmingCharacters(in: .whitespaces).lowercased() ?? ""
            let isOctet = ct == "application/octet-stream"
            let isJson = isJsonContentType(headers: headers)
            guard isOctet || isJson else {
                writeJson(fd, status: "415 Unsupported Media Type", obj: [
                    "ok": false,
                    "code": "unsupported_media_type",
                    "error": "Content-Type must be application/octet-stream or application/json"
                ])
                return
            }
            var bundleData: Data? = nil
            var doReset = false
            if isOctet {
                bundleData = req.body
            } else if let json = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any] {
                if (json["reset"] as? Bool) == true {
                    doReset = true
                } else if let b64 = (json["bundle_base64"] as? String) ?? (json["bundle_b64"] as? String),
                          let decoded = Data(base64Encoded: b64) {
                    bundleData = decoded
                } else if let dirPath = (json["patch_dir"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                          !dirPath.isEmpty {
                    do {
                        bundleData = try XCLoomResourcePatchWireCodec.encodeDirectoryToBundle(
                            dirURL: URL(fileURLWithPath: dirPath, isDirectory: true)
                        )
                    } catch let err as XCLoomResourcePatchValidationError {
                        writeJson(fd, status: "422 Unprocessable Entity", obj: [
                            "ok": false,
                            "error_kind": err.kind.rawValue,
                            "error": err.description
                        ])
                        return
                    } catch {
                        writeJson(fd, status: "422 Unprocessable Entity", obj: [
                            "ok": false,
                            "error": "\(error)"
                        ])
                        return
                    }
                }
            }
            if doReset {
                XCLoomResourceRouter.shared.resetToBaseline(triggerRedraw: true, sweepStandaloneLayers: true)
                DispatchQueue.main.sync {
                    NotificationCenter.default.post(name: Self.reloadedNotification, object: nil)
                    _ = self.invalidateSwiftUIViewGraphsOnMain()
                }
                writeJson(fd, status: "200 OK", obj: [
                    "ok": true,
                    "reset": true,
                    "persisted_clear": true,
                    "generation": 0,
                    "pid": ProcessInfo.processInfo.processIdentifier
                ])
                return
            }
            guard let wire = bundleData, !wire.isEmpty else {
                writeJson(fd, status: "400 Bad Request", obj: [
                    "ok": false,
                    "error": "missing XCLRP1 bundle payload, bundle_base64, patch_dir, or reset"
                ])
                return
            }
            do {
                let res = try XCLoomResourceRouter.shared.applyPatchBundleData(wire, triggerRedraw: false)
                var invalidatedHostingViews = 0
                DispatchQueue.main.sync {
                    self.patchGen += 1
                    NotificationCenter.default.post(name: Self.reloadedNotification, object: nil)
                    invalidatedHostingViews = self.invalidateSwiftUIViewGraphsOnMain()
                    #if os(macOS)
                    for win in NSApplication.shared.windows {
                        win.contentView?.needsLayout = true
                        win.contentView?.layoutSubtreeIfNeeded()
                        win.contentView?.needsDisplay = true
                    }
                    #elseif canImport(UIKit)
                    for scene in UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }) {
                        for win in scene.windows {
                            win.setNeedsLayout()
                            win.layoutIfNeeded()
                            win.rootViewController?.view.setNeedsLayout()
                            win.rootViewController?.view.layoutIfNeeded()
                            win.rootViewController?.view.setNeedsDisplay()
                        }
                    }
                    #endif
                }
                writeJson(fd, status: "200 OK", obj: [
                    "ok": true,
                    "pid": ProcessInfo.processInfo.processIdentifier,
                    "generation": res.generation,
                    "active_layers": res.activeLayerCount,
                    "updated_assets": res.updatedAssets,
                    "updated_localized": res.updatedLocalized,
                    "tombstones": res.tombstones,
                    "apply_ms": res.applyMs,
                    "invalidated_hosting_views": invalidatedHostingViews
                ])
            } catch let valErr as XCLoomResourcePatchValidationError {
                writeJson(fd, status: "422 Unprocessable Entity", obj: [
                    "ok": false,
                    "error_kind": valErr.kind.rawValue,
                    "error": valErr.description
                ])
            } catch {
                writeJson(fd, status: "422 Unprocessable Entity", obj: [
                    "ok": false,
                    "error": "\(error)"
                ])
            }

        case ("GET", "/frame"):
            var pngData = Data()
            DispatchQueue.main.sync {
                pngData = self.captureOffscreenPng()
            }
            writeBytes(fd, status: "200 OK", contentType: "image/png", data: pngData)

        case ("GET", "/tree"), ("GET", "/inspector/tree"):
            var treeObj: [String: Any] = [:]
            DispatchQueue.main.sync {
                treeObj = self.snapshotViewTree()
            }
            writeJson(fd, status: "200 OK", obj: treeObj)

        case ("POST", "/act"):
            guard isJsonContentType(headers: headers) else {
                writeJson(fd, status: "415 Unsupported Media Type", obj: [
                    "ok": false,
                    "code": "unsupported_media_type",
                    "error": "Content-Type must be application/json"
                ])
                return
            }
            guard !req.body.isEmpty,
                  let json = try? JSONSerialization.jsonObject(with: req.body) as? [String: Any] else {
                writeJson(fd, status: "400 Bad Request", obj: ["ok": false, "error": "invalid action JSON"])
                return
            }
            let op = (json["op"] as? String ?? "tap").trimmingCharacters(in: .whitespaces)
            let target = json["target"] as? String
            let text = json["text"] as? String
            var actStatus = "200 OK"
            var actResp: [String: Any] = [:]
            DispatchQueue.main.sync {
                let outcome = self.performAction(op: op, target: target, text: text, body: json)
                actStatus = outcome.status
                actResp = outcome.payload
            }
            writeJson(fd, status: actStatus, obj: actResp)

        default:
            writeJson(fd, status: "404 Not Found", obj: ["ok": false])
        }
    }

    private func invalidateSwiftUIViewGraphsOnMain() -> Int {
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        typealias InvalidateReplaceableFn = @convention(c) () -> Int32
        typealias InvalidateHostingFn = @convention(c) (UnsafeMutableRawPointer, Int32) -> Int32
        typealias InvalidateGraphFn = @convention(c) (UnsafeMutableRawPointer) -> Int32
        typealias StaticVoidFn = @convention(c) () -> Void

        if let sym = dlsym(rtldDefault, "xcloom_swiftui_invalidate_replaceable_views") {
            _ = unsafeBitCast(sym, to: InvalidateReplaceableFn.self)()
        } else if let sym = dlsym(rtldDefault, "$s7SwiftUI20DebugReplaceableViewV20invalidateEverythingyyFZ")
            ?? dlsym(rtldDefault, "$s7SwiftUI20DebugReplaceableViewP20invalidateEverythingyyFZ") {
            unsafeBitCast(sym, to: StaticVoidFn.self)()
        }

        let invHostingFn: InvalidateHostingFn? = dlsym(rtldDefault, "xcloom_swiftui_invalidate_hosting_view")
            .map { unsafeBitCast($0, to: InvalidateHostingFn.self) }
        let invGraphFn: InvalidateGraphFn? = dlsym(rtldDefault, "xcloom_swiftui_invalidate_view_graph")
            .map { unsafeBitCast($0, to: InvalidateGraphFn.self) }

        func invalidateViewGraphViaMirror(_ hostingView: AnyObject) -> Bool {
            guard let invGraph = invGraphFn else { return false }
            func findGraphObject(_ root: Any, depth: Int) -> AnyObject? {
                if depth > 2 { return nil }
                var cur: Mirror? = Mirror(reflecting: root)
                while let m = cur {
                    for child in m.children {
                        if child.label == "viewGraph" {
                            return child.value as AnyObject
                        }
                        if child.label == "viewGraphHost" {
                            if let found = findGraphObject(child.value, depth: depth + 1) {
                                return found
                            }
                        }
                    }
                    cur = m.superclassMirror
                }
                return nil
            }
            guard let vgObj = findGraphObject(hostingView, depth: 0) else { return false }
            let ptr = Unmanaged.passUnretained(vgObj).toOpaque()
            return invGraph(ptr) != 0
        }

        var invalidatedCount = 0
        #if os(macOS)
        func walkMac(_ v: NSView) {
            let clsName = NSStringFromClass(type(of: v))
            if clsName.contains("NSHostingView") {
                var did = false
                if let invHosting = invHostingFn {
                    let ptr = Unmanaged.passUnretained(v).toOpaque()
                    did = ((invHosting(ptr, 0) & 7) != 0)
                }
                if !did {
                    did = invalidateViewGraphViaMirror(v)
                }
                if did {
                    invalidatedCount += 1
                }
                v.needsLayout = true
                v.layoutSubtreeIfNeeded()
                v.needsDisplay = true
            }
            for sub in v.subviews { walkMac(sub) }
        }
        for win in NSApplication.shared.windows {
            if let root = win.contentView {
                walkMac(root)
            }
        }
        #elseif canImport(UIKit)
        func walkIOS(_ v: UIView) {
            let clsName = NSStringFromClass(type(of: v))
            if clsName.contains("UIHostingView") {
                var did = false
                if let invHosting = invHostingFn {
                    let ptr = Unmanaged.passUnretained(v).toOpaque()
                    did = ((invHosting(ptr, 1) & 7) != 0)
                }
                if !did {
                    did = invalidateViewGraphViaMirror(v)
                }
                if did {
                    invalidatedCount += 1
                }
                v.setNeedsLayout()
                v.layoutIfNeeded()
                v.setNeedsDisplay()
            }
            for sub in v.subviews { walkIOS(sub) }
        }
        for scene in UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }) {
            for win in scene.windows {
                walkIOS(win)
            }
        }
        #endif
        return invalidatedCount
    }

    private func captureOffscreenPng() -> Data {
        #if os(macOS)
        guard let view = NSApplication.shared.windows.first?.contentView,
              view.bounds.width > 0, view.bounds.height > 0,
              let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else {
            return Data()
        }
        view.cacheDisplay(in: view.bounds, to: rep)
        return rep.representation(using: .png, properties: [:]) ?? Data()
        #elseif canImport(UIKit)
        guard let win = resolveForegroundIOSWindow(),
              win.bounds.width > 0, win.bounds.height > 0 else {
            return Data()
        }
        let renderer = UIGraphicsImageRenderer(bounds: win.bounds)
        return renderer.pngData { _ in
            win.drawHierarchy(in: win.bounds, afterScreenUpdates: false)
        }
        #else
        return Data()
        #endif
    }

    #if os(macOS)
    private func collectMacViews() -> (root: NSView?, items: [(id: String, label: String, view: NSView, dict: [String: Any])]) {
        guard let root = NSApplication.shared.windows.first?.contentView else {
            return (nil, [])
        }
        var items: [(id: String, label: String, view: NSView, dict: [String: Any])] = []
        var counter = 0
        func walk(_ v: NSView) {
            if v.isHidden || v.alphaValue <= 0.01 { return }
            counter += 1
            let elemId = "@e\(counter)"
            let r = root.convert(v.bounds, from: v)
            let topY = root.isFlipped ? r.minY : (root.bounds.height - r.maxY)
            let lbl: String
            if let btn = v as? NSButton, !btn.title.isEmpty {
                lbl = btn.title
            } else if let tf = v as? NSTextField, !tf.stringValue.isEmpty {
                lbl = tf.stringValue
            } else {
                lbl = v.accessibilityLabel() ?? ""
            }
            let dict: [String: Any] = [
                "id": elemId,
                "role": String(describing: type(of: v)),
                "swift_type": String(reflecting: type(of: v)),
                "label": lbl,
                "frame": [
                    "x": Double(r.minX),
                    "y": Double(topY),
                    "w": Double(r.width),
                    "h": Double(r.height)
                ]
            ]
            items.append((id: elemId, label: lbl, view: v, dict: dict))
            for sub in v.subviews { walk(sub) }
        }
        walk(root)
        return (root, items)
    }
    #elseif canImport(UIKit)
    private func resolveForegroundWindowScene() -> UIWindowScene? {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        return scenes.sorted { a, b in
            func rank(_ s: UIScene.ActivationState) -> Int {
                switch s {
                case .foregroundActive: return 0
                case .foregroundInactive: return 1
                case .background: return 2
                default: return 3
                }
            }
            return rank(a.activationState) < rank(b.activationState)
        }.first(where: { !$0.windows.isEmpty }) ?? scenes.first
    }

    private func resolveForegroundIOSWindow() -> UIWindow? {
        guard let scene = resolveForegroundWindowScene() else { return nil }
        if let kw = scene.keyWindow, !kw.isHidden, kw.bounds.width > 0, kw.bounds.height > 0 {
            return kw
        }
        if let vis = scene.windows.first(where: { !$0.isHidden && $0.bounds.width > 0 && $0.bounds.height > 0 }) {
            return vis
        }
        return scene.keyWindow ?? scene.windows.first
    }

    private struct UncheckedBox<T>: @unchecked Sendable {
        let value: T
    }

    private struct CollectedIOSElement {
        let id: String
        let identifier: String
        let label: String
        let value: String
        let frame: CGRect
        let interactive: Bool
        let view: UIView
        let axObject: NSObject?
        let dict: [String: Any]
    }

    @MainActor
    private static func isSensitiveTextInput(_ traits: UITextInputTraits) -> Bool {
        if traits.isSecureTextEntry == true {
            return true
        }
        if let contentType = traits.textContentType {
            if contentType == .password || contentType == .newPassword || contentType == .oneTimeCode {
                return true
            }
        }
        return false
    }

    @MainActor
    private static func extractAccessibilityIdentifier(_ obj: NSObject) -> String {
        if let ident = (obj as? UIAccessibilityIdentification)?.accessibilityIdentifier {
            let trimmed = ident.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        // SwiftUI.AccessibilityNode implements -accessibilityIdentifier without conforming to
        // UIAccessibilityIdentification in Swift's existential witness table.
        let sel = Selector(("accessibilityIdentifier"))
        if obj.responds(to: sel),
           let raw = obj.perform(sel)?.takeUnretainedValue() as? String {
            return raw.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return ""
    }

    @MainActor
    private static func enableSwiftUIAccessibilityIfNeeded(_ view: UIView) {
        let clsName = String(describing: type(of: view))
        guard clsName.contains("UIHostingView") else { return }
        typealias EnableAxFn = @convention(c) (UnsafeMutableRawPointer?) -> Int32
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        guard let sym = dlsym(rtldDefault, "xcloom_swiftui_enable_accessibility") else { return }
        let fn = unsafeBitCast(sym, to: EnableAxFn.self)
        let didEnable = fn(Unmanaged.passUnretained(view).toOpaque())
        if didEnable != 0 {
            view.setNeedsLayout()
            view.layoutIfNeeded()
        }
    }

    @MainActor
    private static func childAccessibilityElements(of obj: NSObject) -> [Any] {
        if let elems = obj.accessibilityElements, !elems.isEmpty {
            return elems
        }
        let cnt = obj.accessibilityElementCount()
        if cnt > 0 && cnt != NSNotFound && cnt <= 200 {
            var collected: [Any] = []
            collected.reserveCapacity(cnt)
            for idx in 0..<cnt {
                if let child = obj.accessibilityElement(at: idx) {
                    collected.append(child)
                }
            }
            if !collected.isEmpty {
                return collected
            }
        }
        if #available(iOS 17.0, tvOS 17.0, *), let autoElems = obj.automationElements, !autoElems.isEmpty {
            return autoElems
        }
        return []
    }

    private func collectIOSViews() -> (win: UIWindow?, items: [CollectedIOSElement], children: [[String: Any]]) {
        guard let win = resolveForegroundIOSWindow() else {
            return (nil, [], [])
        }
        let winBox = UncheckedBox(value: win)
        let resBox: UncheckedBox<(win: UIWindow?, items: [CollectedIOSElement], children: [[String: Any]])> = MainActor.assumeIsolated {
        let win = winBox.value
        var items: [CollectedIOSElement] = []
        var counter = 0
        var seenAxIds = Set<ObjectIdentifier>()

        @MainActor func axRoleAndFlags(_ obj: NSObject, label: String) -> (role: String, interactive: Bool, enabled: Bool, selected: Bool) {
            let traits = obj.accessibilityTraits
            let isBtn = traits.contains(.button)
            let isLink = traits.contains(.link)
            let isAdj = traits.contains(.adjustable)
            let isSearch = traits.contains(.searchField)
            let isKey = traits.contains(.keyboardKey)
            let isHeader = traits.contains(.header)
            let isImg = traits.contains(.image)
            let isStaticText = traits.contains(.staticText)
            let selected = traits.contains(.selected)
            let enabled = !traits.contains(.notEnabled)
            let hasCustomActions = !(obj.accessibilityCustomActions ?? []).isEmpty
            let role: String
            if isBtn { role = "Button" }
            else if isLink { role = "Link" }
            else if isAdj { role = "Slider" }
            else if isSearch { role = "SearchField" }
            else if isKey { role = "Key" }
            else if isHeader { role = "Heading" }
            else if isImg { role = "Image" }
            else if isStaticText || !label.isEmpty { role = "StaticText" }
            else { role = String(describing: type(of: obj)) }
            let interactive = isBtn || isLink || isAdj || isSearch || isKey || hasCustomActions
            return (role, interactive, enabled, selected)
        }

        @MainActor func walkAccessibilityElement(_ elem: Any, hostView: UIView, depth: Int) -> [[String: Any]] {
            if depth > 16 || counter >= 1500 { return [] }
            guard let obj = elem as? NSObject else { return [] }
            if !seenAxIds.insert(ObjectIdentifier(obj)).inserted { return [] }
            if let subView = obj as? UIView, subView !== hostView { return [] }
            let rawLabel = (obj.accessibilityLabel ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let rawValue = (obj.accessibilityValue ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let rawId = Self.extractAccessibilityIdentifier(obj)
            let screenRect = obj.accessibilityFrame
            let rectSane = !screenRect.isNull
                && !screenRect.isInfinite
                && screenRect.origin.x.isFinite
                && screenRect.origin.y.isFinite
                && screenRect.width.isFinite
                && screenRect.height.isFinite
                && screenRect.width > 0.5
                && screenRect.height > 0.5
            let winRect = rectSane
                ? win.convert(screenRect, from: nil)
                : win.convert(hostView.bounds, from: hostView)
            let effectiveLabel = !rawLabel.isEmpty ? rawLabel : rawValue
            let meta = axRoleAndFlags(obj, label: effectiveLabel)

            var childNodes: [[String: Any]] = []
            for child in Self.childAccessibilityElements(of: obj) {
                childNodes.append(contentsOf: walkAccessibilityElement(child, hostView: hostView, depth: depth + 1))
            }

            let hasSelfContent = !effectiveLabel.isEmpty || !rawId.isEmpty || !rawValue.isEmpty || meta.interactive
            if !hasSelfContent {
                return childNodes
            }
            counter += 1
            let elemId = "@e\(counter)"
            let dict: [String: Any] = [
                "id": elemId,
                "role": meta.role,
                "type": meta.role,
                "swift_type": String(reflecting: type(of: obj)),
                "label": effectiveLabel,
                "title": effectiveLabel,
                "identifier": rawId,
                "value": rawValue,
                "enabled": meta.enabled,
                "focused": false,
                "selected": meta.selected,
                "interactive": meta.interactive,
                "frame": [
                    "x": Double(winRect.minX),
                    "y": Double(winRect.minY),
                    "w": Double(winRect.width),
                    "h": Double(winRect.height),
                    "width": Double(winRect.width),
                    "height": Double(winRect.height)
                ]
            ]
            items.append(CollectedIOSElement(
                id: elemId,
                identifier: rawId,
                label: effectiveLabel,
                value: rawValue,
                frame: winRect,
                interactive: meta.interactive,
                view: hostView,
                axObject: obj,
                dict: dict
            ))
            var node = dict
            node["children"] = childNodes
            return [node]
        }

        @MainActor func walk(_ v: UIView, depth: Int) -> [String: Any]? {
            if v.isHidden || v.alpha <= 0.01 || depth > 28 || counter >= 1500 { return nil }
            seenAxIds.insert(ObjectIdentifier(v))
            counter += 1
            let elemId = "@e\(counter)"
            let r = win.convert(v.bounds, from: v)
            let lbl: String
            var valStr = v.accessibilityValue ?? ""
            if let ul = v as? UILabel, let t = ul.text, !t.isEmpty { lbl = t }
            else if let ub = v as? UIButton, let t = ub.currentTitle, !t.isEmpty { lbl = t }
            else if let tf = v as? UITextField {
                let sec = Self.isSensitiveTextInput(tf)
                let t = tf.text ?? ""
                lbl = sec ? (t.isEmpty ? (tf.placeholder ?? v.accessibilityLabel ?? "") : "[REDACTED]") : (!t.isEmpty ? t : (tf.placeholder ?? v.accessibilityLabel ?? ""))
                valStr = sec ? (t.isEmpty ? "" : "[REDACTED]") : t
            } else if let tv = v as? UITextView {
                let sec = Self.isSensitiveTextInput(tv)
                let t = tv.text ?? ""
                lbl = sec ? (t.isEmpty ? (v.accessibilityLabel ?? "") : "[REDACTED]") : (!t.isEmpty ? t : (v.accessibilityLabel ?? ""))
                valStr = sec ? (t.isEmpty ? "" : "[REDACTED]") : t
            } else if let sw = v as? UISwitch { lbl = v.accessibilityLabel ?? ""; valStr = sw.isOn ? "1" : "0" }
            else if let sl = v as? UISlider { lbl = v.accessibilityLabel ?? ""; valStr = String(format: "%.2f", sl.value) }
            else { lbl = v.accessibilityLabel ?? "" }
            let ident = v.accessibilityIdentifier ?? ""
            let roleName = String(describing: type(of: v))
            let hasTap = v.isUserInteractionEnabled && (v.gestureRecognizers ?? []).contains { $0.isEnabled && $0 is UITapGestureRecognizer }
            let interactive = (v is UIControl) || hasTap || v.isAccessibilityElement
            let enabled = (v as? UIControl)?.isEnabled ?? v.isUserInteractionEnabled
            let selected = (v as? UIControl)?.isSelected ?? false
            let dict: [String: Any] = [
                "id": elemId,
                "role": roleName,
                "type": roleName,
                "swift_type": String(reflecting: type(of: v)),
                "label": lbl,
                "title": lbl,
                "identifier": ident,
                "value": valStr,
                "enabled": enabled,
                "focused": v.isFirstResponder,
                "selected": selected,
                "interactive": interactive,
                "frame": [
                    "x": Double(r.minX),
                    "y": Double(r.minY),
                    "w": Double(r.width),
                    "h": Double(r.height),
                    "width": Double(r.width),
                    "height": Double(r.height)
                ]
            ]
            items.append(CollectedIOSElement(
                id: elemId,
                identifier: ident,
                label: lbl,
                value: valStr,
                frame: r,
                interactive: interactive,
                view: v,
                axObject: nil,
                dict: dict
            ))
            var childNodes: [[String: Any]] = []
            var axChildren = Self.childAccessibilityElements(of: v)
            if (axChildren.isEmpty || (v.accessibilityElements ?? []).isEmpty)
                && (v.subviews.isEmpty || roleName.contains("UIHostingView") || roleName.contains("PlatformViewHost")) {
                Self.enableSwiftUIAccessibilityIfNeeded(v)
                axChildren = Self.childAccessibilityElements(of: v)
            }
            for child in axChildren {
                childNodes.append(contentsOf: walkAccessibilityElement(child, hostView: v, depth: depth + 1))
            }
            for sub in v.subviews {
                if let c = walk(sub, depth: depth + 1) { childNodes.append(c) }
            }
            var node = dict
            node["children"] = childNodes
            return node
        }
        let roots = walk(win, depth: 0).map { [$0] } ?? []
        return UncheckedBox(value: (win, items, roots))
        }
        return resBox.value
    }

    @MainActor
    private static func pickBestMatchedIOSElement(_ matches: [CollectedIOSElement]) -> CollectedIOSElement? {
        if matches.isEmpty { return nil }
        return matches.first(where: { $0.interactive && $0.axObject != nil })
            ?? matches.first(where: { $0.interactive })
            ?? matches.first(where: { $0.axObject != nil })
            ?? matches.first
    }

    @MainActor
    private static func hitTestCollectedIOSElement(
        at pt: CGPoint,
        flat: [CollectedIOSElement],
        win: UIWindow
    ) -> CollectedIOSElement {
        let axHits = flat.filter { el in
            el.axObject != nil
                && el.frame.width > 0.5
                && el.frame.height > 0.5
                && el.frame.contains(pt)
        }
        let interactiveAxHits = axHits.filter { $0.interactive }
        if let bestInteractiveAx = interactiveAxHits.min(by: { a, b in
            (a.frame.width * a.frame.height) < (b.frame.width * b.frame.height)
        }) {
            return bestInteractiveAx
        }
        let hitView = win.hitTest(pt, with: nil) ?? win
        if hitView is UIControl {
            if let matchedCtrl = flat.first(where: { $0.axObject == nil && $0.view === hitView }) {
                return matchedCtrl
            }
            return CollectedIOSElement(
                id: "",
                identifier: hitView.accessibilityIdentifier ?? "",
                label: hitView.accessibilityLabel ?? "",
                value: hitView.accessibilityValue ?? "",
                frame: win.convert(hitView.bounds, from: hitView),
                interactive: true,
                view: hitView,
                axObject: nil,
                dict: [:]
            )
        }
        if let bestAx = axHits.min(by: { a, b in
            (a.frame.width * a.frame.height) < (b.frame.width * b.frame.height)
        }) {
            return bestAx
        }
        if let matched = flat.first(where: { $0.axObject == nil && $0.view === hitView }) {
            return matched
        }
        return CollectedIOSElement(
            id: "",
            identifier: hitView.accessibilityIdentifier ?? "",
            label: hitView.accessibilityLabel ?? "",
            value: hitView.accessibilityValue ?? "",
            frame: win.convert(hitView.bounds, from: hitView),
            interactive: hitView is UIControl || hitView.isAccessibilityElement,
            view: hitView,
            axObject: nil,
            dict: [:]
        )
    }

    @MainActor
    private func resolveIOSActionTarget(
        target: String?,
        body: [String: Any],
        flat: [CollectedIOSElement],
        win: UIWindow
    ) -> CollectedIOSElement? {
        if let explicitX = doubleParam(body, "x"),
           let explicitY = doubleParam(body, "y") {
            return Self.hitTestCollectedIOSElement(at: CGPoint(x: explicitX, y: explicitY), flat: flat, win: win)
        }
        let fallbackTarget = (body["target_accessibility_id"] as? String)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .flatMap { $0.isEmpty ? nil : "id:\($0)" }
        guard let rawTarget = (target ?? fallbackTarget)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !rawTarget.isEmpty else {
            return flat.first(where: { $0.axObject == nil && $0.view === win })
                ?? CollectedIOSElement(
                    id: "",
                    identifier: win.accessibilityIdentifier ?? "",
                    label: "",
                    value: "",
                    frame: win.bounds,
                    interactive: false,
                    view: win,
                    axObject: nil,
                    dict: [:]
                )
        }
        if rawTarget.hasPrefix("@e") {
            return flat.first(where: { $0.id == rawTarget })
        }
        if let (px, py) = parseCoordTarget(rawTarget) {
            return Self.hitTestCollectedIOSElement(at: CGPoint(x: px, y: py), flat: flat, win: win)
        }
        if rawTarget.hasPrefix("id:") {
            let needle = String(rawTarget.dropFirst(3))
            guard !needle.isEmpty else { return nil }
            return Self.pickBestMatchedIOSElement(flat.filter { $0.identifier == needle })
        }
        if rawTarget.hasPrefix("label~:") {
            let needle = String(rawTarget.dropFirst(7))
            guard !needle.isEmpty else { return nil }
            return Self.pickBestMatchedIOSElement(flat.filter {
                $0.label.localizedCaseInsensitiveContains(needle)
            })
        }
        if rawTarget.hasPrefix("label:") {
            let needle = String(rawTarget.dropFirst(6))
            guard !needle.isEmpty else { return nil }
            return Self.pickBestMatchedIOSElement(flat.filter { $0.label == needle })
        }
        if rawTarget.hasPrefix("text~:") {
            let needle = String(rawTarget.dropFirst(6))
            guard !needle.isEmpty else { return nil }
            return Self.pickBestMatchedIOSElement(flat.filter {
                $0.label.localizedCaseInsensitiveContains(needle)
                    || $0.value.localizedCaseInsensitiveContains(needle)
            })
        }
        if rawTarget.hasPrefix("text:") {
            let needle = String(rawTarget.dropFirst(5))
            guard !needle.isEmpty else { return nil }
            return Self.pickBestMatchedIOSElement(flat.filter {
                $0.label == needle || $0.value == needle
            })
        }
        return Self.pickBestMatchedIOSElement(flat.filter {
            (!($0.identifier.isEmpty) && $0.identifier == rawTarget) || $0.label == rawTarget
        })
    }
    #endif

    private func snapshotViewTree() -> [String: Any] {
        #if os(macOS)
        let (root, items) = collectMacViews()
        var out: [String: Any] = ["ok": true, "patch_gen": patchGen, "elements": items.map { $0.dict }]
        if let r = root, r.bounds.width > 0, r.bounds.height > 0 {
            out["viewport"] = ["width": Double(r.bounds.width), "height": Double(r.bounds.height)]
        }
        return out
        #elseif canImport(UIKit)
        let (win, items, children) = collectIOSViews()
        var out: [String: Any] = ["ok": true, "patch_gen": patchGen, "role": "Application", "elements": items.map { $0.dict }, "children": children]
        let scene = resolveForegroundWindowScene()
        let bounds = win?.bounds ?? scene?.coordinateSpace.bounds ?? .zero
        if bounds.width > 0 && bounds.height > 0 {
            out["viewport"] = ["width": Double(bounds.width), "height": Double(bounds.height)]
            out["frame"] = ["x": Double(bounds.origin.x), "y": Double(bounds.origin.y), "width": Double(bounds.width), "height": Double(bounds.height)]
            let tc = win?.traitCollection ?? scene?.traitCollection
            let hClass: String = {
                switch tc?.horizontalSizeClass {
                case .compact?: return "compact"
                case .regular?: return "regular"
                default: return bounds.width >= 620.0 ? "regular" : "compact"
                }
            }()
            out["horizontalSizeClass"] = hClass
        }
        return out
        #else
        return ["ok": true, "patch_gen": patchGen, "elements": []]
        #endif
    }

    private func doubleParam(_ body: [String: Any], _ key: String) -> Double? {
        if let d = body[key] as? Double { return d }
        if let n = body[key] as? NSNumber { return n.doubleValue }
        return nil
    }

    private func resolveSwipeVector(
        body: [String: Any],
        boundsWidth: Double,
        boundsHeight: Double
    ) -> (dir: String, dx: Double, dy: Double, error: String?) {
        if let sx = doubleParam(body, "start_x"),
           let sy = doubleParam(body, "start_y"),
           let ex = doubleParam(body, "end_x"),
           let ey = doubleParam(body, "end_y") {
            let moveX = ex - sx
            let moveY = ey - sy
            if abs(moveX) > 0.5 || abs(moveY) > 0.5 {
                // Finger drag up (moveY < 0) scrolls content forward (+dy); finger drag left (moveX < 0) scrolls right (+dx).
                let dir: String
                if abs(moveY) >= abs(moveX) {
                    dir = moveY < 0 ? "up" : "down"
                } else {
                    dir = moveX < 0 ? "left" : "right"
                }
                return (dir, -moveX, -moveY, nil)
            }
        }
        if let rawDx = doubleParam(body, "delta_x"), let rawDy = doubleParam(body, "delta_y") {
            if abs(rawDx) > 0.5 || abs(rawDy) > 0.5 {
                let dir = abs(rawDy) >= abs(rawDx) ? (rawDy >= 0 ? "up" : "down") : (rawDx >= 0 ? "left" : "right")
                return (dir, rawDx, rawDy, nil)
            }
        } else if let rawDy = doubleParam(body, "delta_y"), abs(rawDy) > 0.5 {
            return (rawDy >= 0 ? "up" : "down", 0.0, rawDy, nil)
        } else if let rawDx = doubleParam(body, "delta_x"), abs(rawDx) > 0.5 {
            return (rawDx >= 0 ? "left" : "right", rawDx, 0.0, nil)
        }

        let dir = ((body["direction"] as? String) ?? (body["dir"] as? String) ?? "up")
            .trimmingCharacters(in: .whitespaces)
            .lowercased()
        guard dir == "up" || dir == "down" || dir == "left" || dir == "right" else {
            return (dir, 0.0, 0.0, "swipe direction must be up, down, left, or right (got '\(dir)')")
        }
        let explicitDist = doubleParam(body, "distance").flatMap { $0.isFinite && $0 > 0 ? $0 : nil }
        let stepX = explicitDist ?? max(60.0, boundsWidth * 0.55)
        let stepY = explicitDist ?? max(80.0, boundsHeight * 0.55)
        switch dir {
        case "up": return (dir, 0.0, stepY, nil)
        case "down": return (dir, 0.0, -stepY, nil)
        case "left": return (dir, stepX, 0.0, nil)
        case "right": return (dir, -stepX, 0.0, nil)
        default: return (dir, 0.0, 0.0, "invalid swipe direction")
        }
    }

    private func performAction(
        op: String,
        target: String?,
        text: String?,
        body: [String: Any]
    ) -> (status: String, payload: [String: Any]) {
        let lowerOp = op.lowercased()
        #if os(macOS)
        let (rootOpt, items) = collectMacViews()
        guard let root = rootOpt else {
            return ("404 Not Found", ["ok": false, "error": "no active AppKit contentView", "patch_gen": patchGen])
        }
        var matchedView: NSView? = nil
        if let t = target?.trimmingCharacters(in: .whitespaces), !t.isEmpty {
            if t.hasPrefix("@e") {
                matchedView = items.first(where: { $0.id == t })?.view
            } else if let (px, py) = parseCoordTarget(t) {
                let ry = root.isFlipped ? CGFloat(py) : (root.bounds.height - CGFloat(py))
                let winPt = root.convert(NSPoint(x: CGFloat(px), y: ry), to: nil)
                matchedView = root.hitTest(winPt) ?? root
            } else {
                matchedView = items.first(where: { $0.label == t })?.view
            }
        } else {
            matchedView = root
        }
        guard let targetView = matchedView else {
            return ("404 Not Found", ["ok": false, "error": "target not found: \(target ?? "")", "patch_gen": patchGen])
        }

        switch lowerOp {
        case "type", "set_value", "fill", "input":
            let val = text ?? ""
            if let tf = targetView as? NSTextField {
                tf.stringValue = val
                _ = tf.sendAction(tf.action, to: tf.target)
                NotificationCenter.default.post(name: NSControl.textDidChangeNotification, object: tf)
            } else {
                targetView.setAccessibilityValue(val)
            }
        case "tap", "press", "click":
            if let btn = targetView as? NSButton {
                btn.performClick(nil)
            } else if let ctrl = targetView as? NSControl {
                _ = ctrl.sendAction(ctrl.action, to: ctrl.target)
            } else {
                _ = targetView.accessibilityPerformPress()
            }
        case "swipe", "scroll", "drag":
            var scrollView: NSScrollView? = nil
            var cursor: NSView? = targetView
            while let v = cursor {
                if let sv = v as? NSScrollView {
                    scrollView = sv
                    break
                }
                cursor = v.superview
            }
            if scrollView == nil {
                let candidates = items.compactMap { $0.view as? NSScrollView }
                scrollView = candidates.first(where: { sv in
                    guard let doc = sv.documentView else { return false }
                    return doc.bounds.height > sv.contentView.bounds.height + 1.0
                        || doc.bounds.width > sv.contentView.bounds.width + 1.0
                }) ?? candidates.first
            }
            guard let sv = scrollView else {
                return ("422 Unprocessable Entity", [
                    "ok": false,
                    "error": "no_scrollable_view",
                    "op": lowerOp,
                    "detail": "no NSScrollView found in active window; swipe was not performed",
                    "patch_gen": patchGen
                ])
            }
            let clip = sv.contentView
            let vec = resolveSwipeVector(
                body: body,
                boundsWidth: Double(clip.bounds.width),
                boundsHeight: Double(clip.bounds.height)
            )
            if let err = vec.error {
                return ("400 Bad Request", [
                    "ok": false,
                    "error": "invalid_direction",
                    "op": lowerOp,
                    "detail": err,
                    "patch_gen": patchGen
                ])
            }
            let docBounds = sv.documentView?.bounds ?? clip.bounds
            let maxX = max(0.0, docBounds.width - clip.bounds.width)
            let maxY = max(0.0, docBounds.height - clip.bounds.height)
            let cur = clip.bounds.origin
            let signedDy = (sv.documentView?.isFlipped ?? clip.isFlipped) ? CGFloat(vec.dy) : CGFloat(-vec.dy)
            let next = NSPoint(
                x: min(maxX, max(0.0, cur.x + CGFloat(vec.dx))),
                y: min(maxY, max(0.0, cur.y + signedDy))
            )
            clip.scroll(to: next)
            sv.reflectScrolledClipView(clip)
            root.needsLayout = true
            root.layoutSubtreeIfNeeded()
            root.needsDisplay = true
            return ("200 OK", [
                "ok": true,
                "op": lowerOp,
                "target": target ?? "",
                "direction": vec.dir,
                "content_offset": ["x": Double(next.x), "y": Double(next.y)],
                "patch_gen": patchGen
            ])
        default:
            return ("400 Bad Request", [
                "ok": false,
                "error": "unsupported_op",
                "op": lowerOp,
                "detail": "XCLoomHotAgent cannot perform '\(lowerOp)' in-process (supported: tap, type, swipe, scroll, drag)",
                "patch_gen": patchGen
            ])
        }
        root.needsLayout = true
        root.layoutSubtreeIfNeeded()
        root.needsDisplay = true
        return ("200 OK", ["ok": true, "op": lowerOp, "target": target ?? "", "patch_gen": patchGen])

        #elseif canImport(UIKit)
        let bodyBox = UncheckedBox(value: body)
        let resBox: UncheckedBox<(status: String, payload: [String: Any])> = MainActor.assumeIsolated {
        let body = bodyBox.value
        let (winOpt, items, _) = self.collectIOSViews()
        guard let win = winOpt else {
            return UncheckedBox(value: ("404 Not Found", ["ok": false, "error": "no active UIKit window", "patch_gen": self.patchGen]))
        }
        guard let matched = self.resolveIOSActionTarget(target: target, body: body, flat: items, win: win) else {
            return UncheckedBox(value: ("404 Not Found", ["ok": false, "error": "target not found: \(target ?? "")", "patch_gen": self.patchGen]))
        }
        let targetView = matched.view

        switch lowerOp {
        case "type", "set_value", "fill", "input":
            let val = text ?? ""
            var inputView: UIView? = (targetView is UITextField || targetView is UITextView) ? targetView : nil
            if inputView == nil && matched.axObject != nil {
                inputView = items.first(where: { el in
                    el.axObject == nil
                        && (el.view is UITextField || el.view is UITextView)
                        && el.frame.intersects(matched.frame)
                })?.view
            }
            if let tf = inputView as? UITextField {
                tf.text = val
                tf.sendActions(for: .editingChanged)
            } else if let tv = inputView as? UITextView {
                tv.text = val
                tv.delegate?.textViewDidChange?(tv)
                NotificationCenter.default.post(name: UITextView.textDidChangeNotification, object: tv)
            } else {
                return UncheckedBox(value: ("422 Unprocessable Entity", [
                    "ok": false,
                    "error": "target_not_text_input",
                    "op": lowerOp,
                    "target": target ?? "",
                    "detail": "\(type(of: matched.axObject ?? targetView)) is not a UITextField or UITextView; nothing was typed",
                    "patch_gen": self.patchGen
                ]))
            }
        case "tap", "press", "click":
            var activated = false
            if let axObj = matched.axObject {
                if axObj.accessibilityActivate() {
                    activated = true
                } else if let ctrl = axObj as? UIControl {
                    ctrl.sendActions(for: .touchUpInside)
                    activated = true
                }
            } else if let ctrl = targetView as? UIControl {
                ctrl.sendActions(for: .touchUpInside)
                activated = true
            } else if targetView.accessibilityActivate() {
                activated = true
            }
            if !activated {
                return UncheckedBox(value: ("422 Unprocessable Entity", [
                    "ok": false,
                    "error": "action_not_performed",
                    "op": lowerOp,
                    "target": target ?? "",
                    "detail": "\(type(of: matched.axObject ?? targetView)) is not a UIControl and declined accessibilityActivate(); nothing was tapped",
                    "patch_gen": self.patchGen
                ]))
            }
        case "swipe", "scroll", "drag":
            var scrollView: UIScrollView? = nil
            var cursor: UIView? = targetView
            while let v = cursor {
                if let sv = v as? UIScrollView {
                    scrollView = sv
                    break
                }
                cursor = v.superview
            }
            let prelimVec = self.resolveSwipeVector(
                body: body,
                boundsWidth: Double(win.bounds.width),
                boundsHeight: Double(win.bounds.height)
            )
            if let err = prelimVec.error {
                return UncheckedBox(value: ("400 Bad Request", [
                    "ok": false,
                    "error": "invalid_direction",
                    "op": lowerOp,
                    "detail": err,
                    "patch_gen": self.patchGen
                ]))
            }
            if scrollView == nil {
                let isVertical = (prelimVec.dir == "up" || prelimVec.dir == "down")
                let candidates = items.compactMap { $0.axObject == nil ? ($0.view as? UIScrollView) : nil }
                scrollView = candidates.first(where: { sv in
                    if isVertical {
                        return sv.contentSize.height > sv.bounds.height + 1.0
                    } else {
                        return sv.contentSize.width > sv.bounds.width + 1.0
                    }
                }) ?? candidates.first
            }
            guard let sv = scrollView else {
                return UncheckedBox(value: ("422 Unprocessable Entity", [
                    "ok": false,
                    "error": "no_scrollable_view",
                    "op": lowerOp,
                    "detail": "no UIScrollView found in active window; swipe was not performed",
                    "patch_gen": self.patchGen
                ]))
            }
            let vec = self.resolveSwipeVector(
                body: body,
                boundsWidth: Double(sv.bounds.width),
                boundsHeight: Double(sv.bounds.height)
            )
            let inset = sv.adjustedContentInset
            let minX = -inset.left
            let maxX = max(minX, sv.contentSize.width - sv.bounds.width + inset.right)
            let minY = -inset.top
            let maxY = max(minY, sv.contentSize.height - sv.bounds.height + inset.bottom)
            let cur = sv.contentOffset
            let next = CGPoint(
                x: min(maxX, max(minX, cur.x + CGFloat(vec.dx))),
                y: min(maxY, max(minY, cur.y + CGFloat(vec.dy)))
            )
            sv.setContentOffset(next, animated: false)
            win.setNeedsLayout()
            win.layoutIfNeeded()
            return UncheckedBox(value: ("200 OK", [
                "ok": true,
                "op": lowerOp,
                "target": target ?? "",
                "direction": vec.dir,
                "content_offset": ["x": Double(next.x), "y": Double(next.y)],
                "patch_gen": self.patchGen
            ]))
        default:
            return UncheckedBox(value: ("400 Bad Request", [
                "ok": false,
                "error": "unsupported_op",
                "op": lowerOp,
                "detail": "XCLoomHotAgent cannot perform '\(lowerOp)' in-process (supported: tap, type, swipe, scroll, drag)",
                "patch_gen": self.patchGen
            ]))
        }
        win.setNeedsLayout()
        win.layoutIfNeeded()
        RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.006))
        win.setNeedsLayout()
        win.layoutIfNeeded()
        return UncheckedBox(value: ("200 OK", ["ok": true, "op": lowerOp, "target": target ?? "", "patch_gen": self.patchGen]))
        }
        return resBox.value

        #else
        return ("400 Bad Request", ["ok": false, "error": "unsupported platform", "patch_gen": patchGen])
        #endif
    }

    private func writeJson(_ fd: Int32, status: String, obj: [String: Any]) {
        let data = (try? JSONSerialization.data(withJSONObject: obj)) ?? Data("{}".utf8)
        writeBytes(fd, status: status, contentType: "application/json", data: data)
    }

    private func writeBytes(_ fd: Int32, status: String, contentType: String, data: Data) {
        let header = "HTTP/1.1 \(status)\r\nContent-Type: \(contentType)\r\nContent-Length: \(data.count)\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        _ = header.withCString { write(fd, $0, strlen($0)) }
        data.withUnsafeBytes { rawBuf in
            if let base = rawBuf.baseAddress, data.count > 0 {
                _ = write(fd, base, data.count)
            }
        }
    }
}
"#;

pub(crate) fn send_loopback_reload_request(
    port: u16,
    dylib_path: &Path,
) -> Result<serde_json::Value> {
    let tok = resolve_hot_agent_token(port);
    send_loopback_reload_request_with_token(port, dylib_path, tok.as_deref())
}

pub(crate) fn send_loopback_reload_request_with_token(
    port: u16,
    dylib_path: &Path,
    runner_token: Option<&str>,
) -> Result<serde_json::Value> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;

    let body = serde_json::to_vec(&serde_json::json!({
        "dylib": dylib_path.to_string_lossy()
    }))?;
    let mut req_head = format!(
        "POST /reload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(tok) = runner_token.map(str::trim).filter(|s| !s.is_empty()) {
        req_head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req_head.push_str("Connection: close\r\n\r\n");
    let mut packet = Vec::with_capacity(req_head.len() + body.len());
    packet.extend_from_slice(req_head.as_bytes());
    packet.extend_from_slice(&body);
    stream.write_all(&packet)?;
    stream.flush()?;

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp)?;
    parse_loopback_reload_reply(&resp)
}

/// Push an `XCLRP1` incremental resource-patch wire bundle over loopback `POST /reload_resources`
/// to an active `libXCLoomHotAgent.dylib` or `libXCLoomHotKernel.dylib` listener.
pub fn send_loopback_reload_resources_request(
    port: u16,
    bundle_bytes: &[u8],
) -> Result<serde_json::Value> {
    let tok = resolve_hot_agent_token(port);
    send_loopback_reload_resources_request_with_token(port, bundle_bytes, tok.as_deref())
}

/// Variant of [`send_loopback_reload_resources_request`] with an explicit bearer token.
pub fn send_loopback_reload_resources_request_with_token(
    port: u16,
    bundle_bytes: &[u8],
    runner_token: Option<&str>,
) -> Result<serde_json::Value> {
    if !xcloom_core::edge_tunnel::is_resource_patch_bytes(bundle_bytes) {
        anyhow::bail!(
            "resource patch payload ({} bytes) does not start with XCLRP1 magic header",
            bundle_bytes.len()
        );
    }
    send_loopback_resources_http(port, "application/octet-stream", bundle_bytes, runner_token)
}

/// Reset active in-process resource overlays back to Gen 0 via loopback `POST /reload_resources`
/// (`{"reset": true}`), used to recover cleanly from `resource_stack_full`.
pub fn send_loopback_reset_resources_request_with_token(
    port: u16,
    runner_token: Option<&str>,
) -> Result<serde_json::Value> {
    send_loopback_resources_http(port, "application/json", br#"{"reset":true}"#, runner_token)
}

fn send_loopback_resources_http(
    port: u16,
    content_type: &str,
    body: &[u8],
    runner_token: Option<&str>,
) -> Result<serde_json::Value> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;

    let mut req_head = format!(
        "POST /reload_resources HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(tok) = runner_token.map(str::trim).filter(|s| !s.is_empty()) {
        req_head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req_head.push_str("Connection: close\r\n\r\n");
    stream.write_all(req_head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp)?;
    parse_loopback_reload_reply(&resp)
}

/// Parses the live host's `POST /reload` HTTP reply. An empty or non-JSON body is an error:
/// the host did not tell us whether the dylib was loaded, so the reload is not confirmed.
pub(crate) fn parse_loopback_reload_reply(resp: &[u8]) -> Result<serde_json::Value> {
    let resp_str = String::from_utf8_lossy(resp);
    let Some((_, json_body)) = resp_str.split_once("\r\n\r\n") else {
        anyhow::bail!(
            "host reply to POST /reload has no HTTP body ({} bytes received)",
            resp.len()
        );
    };
    serde_json::from_str(json_body.trim()).map_err(|e| {
        let snippet: String = json_body.chars().take(120).collect();
        anyhow::anyhow!("host reply to POST /reload is not JSON ({e}): {snippet:?}")
    })
}

/// Reads the boolean `ok` field of a host reload reply. A missing or non-boolean `ok` means the
/// outcome is unknown, which is reported as an error instead of being treated as success.
pub(crate) fn loopback_reload_reply_ok(val: &serde_json::Value) -> Result<bool> {
    val.get("ok").and_then(|v| v.as_bool()).ok_or_else(|| {
        anyhow::anyhow!("host reply to POST /reload has no boolean `ok` field: {val}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hot_agent_swift_handles_swipe_scroll_and_rejects_unsupported_ops() {
        assert!(
            XCLOOM_HOT_AGENT_SWIFT.contains("case \"swipe\", \"scroll\", \"drag\":"),
            "HotAgent Swift must explicitly dispatch swipe/scroll/drag"
        );
        assert!(
            XCLOOM_HOT_AGENT_SWIFT.contains("setContentOffset(next, animated: false)"),
            "UIKit swipe must adjust UIScrollView contentOffset"
        );
        assert!(
            XCLOOM_HOT_AGENT_SWIFT.contains("clip.scroll(to: next)"),
            "AppKit swipe must scroll NSScrollView contentView"
        );
        assert!(
            XCLOOM_HOT_AGENT_SWIFT.contains("\"error\": \"unsupported_op\""),
            "HotAgent default branch must reject unknown ops instead of silently tapping"
        );
        assert!(
            XCLOOM_HOT_AGENT_SWIFT.contains("case \"tap\", \"press\", \"click\":"),
            "tap must be an explicit switch arm, not default fallthrough"
        );
    }

    #[test]
    fn hot_agent_swift_traverses_swiftui_accessibility_and_activates_ax_objects() {
        for marker in [
            "xcloom_swiftui_enable_accessibility",
            "Selector((\"accessibilityIdentifier\"))",
            "obj.automationElements",
            "roleName.contains(\"UIHostingView\") || roleName.contains(\"PlatformViewHost\")",
            "let axObject: NSObject?",
            "traits.contains(.searchField)",
            "if rawTarget.hasPrefix(\"id:\")",
            "if rawTarget.hasPrefix(\"label~:\")",
            "if rawTarget.hasPrefix(\"label:\")",
            "if rawTarget.hasPrefix(\"text~:\")",
            "if rawTarget.hasPrefix(\"text:\")",
            "hitTestCollectedIOSElement(at:",
            "if let axObj = matched.axObject {",
            "if axObj.accessibilityActivate() {",
            "\"error\": \"action_not_performed\"",
            "\"error\": \"target_not_text_input\"",
        ] {
            assert!(
                XCLOOM_HOT_AGENT_SWIFT.contains(marker),
                "XCLOOM_HOT_AGENT_SWIFT missing SwiftUI accessibility/act marker `{marker}`"
            );
        }
    }
}
