import XCTest
import Network
#if canImport(UIKit)
import UIKit
#endif

/// XCLoomDeviceRunner: persistent HTTP/1.1 keep-alive XCTest runner.
/// Runs inside Xcode's out-of-process UI-test runner (`bundle.ui-testing`): binds `127.0.0.1`
/// by default, requires the `XCLOOM_RUNNER_TOKEN` it was started with (`xcloom device runner
/// start` passes it as `TEST_RUNNER_XCLOOM_RUNNER_TOKEN`), supports single-roundtrip `POST /xcloom/act`,
/// `GET /xcloom/tree`, `GET /xcloom/screenshot` + WDA-compatible endpoints with live `UIWindowScene`
/// dynamic fold/unfold bounds (`iPhone Duo` `466x678` `.compact` <-> `951x669` `.regular`), and returns
/// `409 Conflict` on `/reload_dylib` directing callers to `XCLoomHotAgent` (`XCLoomDeviceAppHotAgent.swift`).
final class XCLoomDeviceRunnerTests: XCTestCase {
    private static let maxHeaderBytes: Int = 64 * 1024
    private static let maxBodyBytes: UInt64 = 32 * 1024 * 1024

    private var activeApp = XCUIApplication(bundleIdentifier: "com.apple.springboard")
    private var activeBundleId: String = "com.apple.springboard"
    private let runnerServerQueue = DispatchQueue(label: "dev.xcloom.device-runner.http", qos: .userInitiated)
    private var boundPort: UInt16 = 8100
    private let configuredRunnerToken: String = {
        let env = ProcessInfo.processInfo.environment
        let raw = env["XCLOOM_RUNNER_TOKEN"] ?? env["SIMCTL_CHILD_XCLOOM_RUNNER_TOKEN"] ?? ""
        return raw.trimmingCharacters(in: .whitespacesAndNewlines)
    }()

    private static func isFiniteRect(_ r: CGRect) -> Bool {
        !r.isNull && !r.isInfinite
            && r.origin.x.isFinite && r.origin.y.isFinite
            && r.size.width.isFinite && r.size.height.isFinite
            && r.width.isFinite && r.height.isFinite
    }

    private static func finiteDouble(_ v: CGFloat) -> Double {
        let d = Double(v)
        return d.isFinite ? d : 0.0
    }

    private static func safeJSONData(_ obj: Any) -> Data {
        guard JSONSerialization.isValidJSONObject(obj),
              let data = try? JSONSerialization.data(withJSONObject: obj) else {
            return Data("{}".utf8)
        }
        return data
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

    private func extractRequestToken(headers: [String: String]) -> String {
        if let auth = headers["authorization"] {
            let trimmed = auth.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.lowercased().hasPrefix("bearer ") {
                return String(trimmed.dropFirst(7)).trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }
        return (headers["x-xcloom-token"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func validateOriginAndHost(headers: [String: String]) -> (code: String, detail: String)? {
        if headers["origin"] != nil {
            return ("forbidden_origin", "Origin header is not allowed on loopback control plane")
        }
        let host = (headers["host"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let allowedHosts: Set<String> = [
            "127.0.0.1:\(boundPort)",
            "localhost:\(boundPort)",
            "[::1]:\(boundPort)"
        ]
        if !allowedHosts.contains(host) {
            return ("forbidden_host", "Host header must match 127.0.0.1:<port> or localhost:<port>")
        }
        return nil
    }

    private func isAuthorizedRequest(headers: [String: String]) -> Bool {
        guard !configuredRunnerToken.isEmpty else { return false }
        let provided = extractRequestToken(headers: headers)
        guard !provided.isEmpty else { return false }
        return constantTimeEquals(provided, configuredRunnerToken)
    }

    #if canImport(UIKit)
    private static func sceneActivationRank(_ state: UIScene.ActivationState) -> Int {
        switch state {
        case .foregroundActive: return 0
        case .foregroundInactive: return 1
        case .background: return 2
        case .unattached: return 3
        @unknown default: return 4
        }
    }

    private static func resolveInProcessSceneViewport() -> (bounds: CGRect, horizontalSizeClass: String?, verticalSizeClass: String?)? {
        let scenes = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .sorted { sceneActivationRank($0.activationState) < sceneActivationRank($1.activationState) }
        guard let scene = scenes.first(where: { !$0.windows.isEmpty }) ?? scenes.first else {
            return nil
        }
        let win = scene.keyWindow
            ?? scene.windows.first(where: { $0.isKeyWindow && !$0.isHidden && Self.isFiniteRect($0.bounds) && $0.bounds.width > 0 && $0.bounds.height > 0 })
            ?? scene.windows.first(where: { !$0.isHidden && Self.isFiniteRect($0.bounds) && $0.bounds.width > 0 && $0.bounds.height > 0 })
            ?? scene.windows.first
        let bounds: CGRect = {
            if let w = win, Self.isFiniteRect(w.bounds), w.bounds.width > 0, w.bounds.height > 0 {
                return w.bounds
            }
            let cs = scene.coordinateSpace.bounds
            return (Self.isFiniteRect(cs) && cs.width > 0 && cs.height > 0) ? cs : .zero
        }()
        guard Self.isFiniteRect(bounds), bounds.width > 0, bounds.height > 0 else { return nil }
        let traits = win?.traitCollection ?? scene.traitCollection
        let hClass: String = {
            switch traits.horizontalSizeClass {
            case .compact: return "compact"
            case .regular: return "regular"
            default: return bounds.width >= 620.0 ? "regular" : "compact"
            }
        }()
        let vClass: String = {
            switch traits.verticalSizeClass {
            case .compact: return "compact"
            case .regular: return "regular"
            default: return bounds.height >= 620.0 ? "regular" : "compact"
            }
        }()
        return (bounds, hClass, vClass)
    }
    #endif

    /// Resolve the active foreground window bounds & horizontal/vertical size classes dynamically
    /// across live `iPhone Duo` fold/unfold transitions (`466x678` `.compact` <-> `951x669` `.regular`)
    /// without ever consulting static/deprecated screen bounds.
    private func resolveActiveViewport(appSnap: XCUIElementSnapshot?) -> (
        bounds: CGRect,
        horizontalSizeClass: String?,
        verticalSizeClass: String?
    ) {
        if let snap = appSnap {
            let windowFrames = snap.children
                .filter {
                    let f = $0.frame
                    return $0.elementType == .window
                        && Self.isFiniteRect(f)
                        && f.width > 0 && f.height > 0
                }
                .map { $0.frame }
            if let bestWin = windowFrames.max(by: { a, b in
                let aa = Double(a.width) * Double(a.height)
                let ba = Double(b.width) * Double(b.height)
                return (aa.isFinite ? aa : 0.0) < (ba.isFinite ? ba : 0.0)
            }) {
                let hClass = bestWin.width >= 620.0 ? "regular" : "compact"
                let vClass = bestWin.height >= 620.0 ? "regular" : "compact"
                return (bestWin, hClass, vClass)
            }
            if Self.isFiniteRect(snap.frame), snap.frame.width > 0 && snap.frame.height > 0 {
                let hClass = snap.frame.width >= 620.0 ? "regular" : "compact"
                let vClass = snap.frame.height >= 620.0 ? "regular" : "compact"
                return (snap.frame, hClass, vClass)
            }
        }

        let firstWin = activeApp.windows.firstMatch
        if firstWin.exists {
            let wf = firstWin.frame
            if Self.isFiniteRect(wf), wf.width > 0 && wf.height > 0 {
                let hClass = wf.width >= 620.0 ? "regular" : "compact"
                let vClass = wf.height >= 620.0 ? "regular" : "compact"
                return (wf, hClass, vClass)
            }
        }

        #if canImport(UIKit)
        if let sceneViewport = Self.resolveInProcessSceneViewport() {
            return (sceneViewport.bounds, sceneViewport.horizontalSizeClass, sceneViewport.verticalSizeClass)
        }
        #endif

        // Safe fallback only when neither target window nor UIWindowScene exists yet.
        return (CGRect(x: 0, y: 0, width: 393, height: 852), nil, nil)
    }

    private func captureActiveScreenshotPng() -> Data {
        if activeApp.windows.firstMatch.exists {
            return activeApp.screenshot().pngRepresentation
        }
        if let firstScreen = XCUIScreen.screens.first {
            return firstScreen.screenshot().pngRepresentation
        }
        return activeApp.screenshot().pngRepresentation
    }

    private func serializeSnapshot(
        _ snap: XCUIElementSnapshot,
        depth: Int = 0,
        rootViewport: (bounds: CGRect, horizontalSizeClass: String?, verticalSizeClass: String?)? = nil
    ) -> [String: Any] {
        let vp = (depth == 0) ? (rootViewport ?? resolveActiveViewport(appSnap: snap)) : nil
        let rawFr: CGRect = (depth == 0) ? (vp?.bounds ?? snap.frame) : snap.frame
        let fr = Self.isFiniteRect(rawFr) ? rawFr : .zero
        var kids: [[String: Any]] = []
        if depth < 18 {
            for ch in snap.children {
                kids.append(serializeSnapshot(ch, depth: depth + 1, rootViewport: nil))
            }
        }
        var out: [String: Any] = [
            "type": "\(snap.elementType.rawValue)",
            "role": String(describing: snap.elementType),
            "identifier": snap.identifier,
            "label": snap.label,
            "value": (snap.value as? String) ?? "",
            "enabled": snap.isEnabled,
            "selected": snap.isSelected,
            "focused": snap.hasFocus,
            "frame": [
                "x": Self.finiteDouble(fr.origin.x),
                "y": Self.finiteDouble(fr.origin.y),
                "width": Self.finiteDouble(fr.size.width),
                "height": Self.finiteDouble(fr.size.height)
            ],
            "children": kids
        ]
        if let rootVp = vp {
            let vpBounds = Self.isFiniteRect(rootVp.bounds) ? rootVp.bounds : .zero
            out["viewport"] = [
                "width": Self.finiteDouble(vpBounds.size.width),
                "height": Self.finiteDouble(vpBounds.size.height)
            ]
            if let hClass = rootVp.horizontalSizeClass {
                out["horizontalSizeClass"] = hClass
            }
            if let vClass = rootVp.verticalSizeClass {
                out["verticalSizeClass"] = vClass
            }
        }
        return out
    }

    private func tapCoordinate(x: Double, y: Double) {
        let norm = activeApp.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
        norm.withOffset(CGVector(dx: x, dy: y)).tap()
    }

    private func dragCoordinate(fromX: Double, fromY: Double, toX: Double, toY: Double, duration: Double) {
        let root = activeApp.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
        let start = root.withOffset(CGVector(dx: fromX, dy: fromY))
        let end = root.withOffset(CGVector(dx: toX, dy: toY))
        start.press(forDuration: 0.02, thenDragTo: end, withVelocity: .default, thenHoldForDuration: max(0.01, duration * 0.1))
    }

    /// Lets queued main-thread work run once before the post-action snapshot. This is not a
    /// settle measurement and is not reported: the runner runs in its own process and cannot
    /// observe when the app under test finished laying out.
    private func spinMainRunloopOnce() {
        RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.008))
    }

    func testRunPersistentServer() throws {
        guard !configuredRunnerToken.isEmpty else {
            XCTFail("XCLOOM_RUNNER_TOKEN must be set to start XCLoomDeviceRunner loopback control plane")
            return
        }
        let env = ProcessInfo.processInfo.environment
        let portNum = UInt16(env["XCLOOM_RUNNER_PORT"] ?? "8100") ?? 8100
        self.boundPort = portNum
        let rawBind = (env["XCLOOM_RUNNER_BIND"] ?? "127.0.0.1")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let bindHost = rawBind.isEmpty ? "127.0.0.1" : rawBind

        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        if bindHost != "0.0.0.0" && bindHost != "::" {
            params.requiredLocalEndpoint = NWEndpoint.hostPort(
                host: NWEndpoint.Host(bindHost),
                port: NWEndpoint.Port(rawValue: portNum)!
            )
        }
        let listener = (params.requiredLocalEndpoint != nil)
            ? try NWListener(using: params)
            : try NWListener(using: params, on: NWEndpoint.Port(rawValue: portNum)!)
        let keepRunning = expectation(description: "XCLoomDeviceRunner persistent socket")

        listener.stateUpdateHandler = { [weak self] newState in
            if case .ready = newState, let actual = listener.port?.rawValue, actual > 0 {
                self?.boundPort = actual
            }
        }
        listener.newConnectionHandler = { [weak self] conn in
            guard let self = self else {
                conn.cancel()
                return
            }
            conn.start(queue: self.runnerServerQueue)
            let state = HttpConnectionBuffer()
            self.serveKeepAliveConnection(conn, state: state)
        }
        listener.start(queue: runnerServerQueue)
        wait(for: [keepRunning], timeout: 86_400)
        _ = listener
    }

    private struct ParsedHttpHeader {
        let method: String
        let path: String
        let headers: [String: String]
        let contentLength: Int
        let bodyStart: Int
        let neededTotal: Int
    }

    private struct ParsedHttpRequest {
        let method: String
        let path: String
        let headers: [String: String]
        let rawBody: Data
        let body: [String: Any]
    }

    private final class HttpConnectionBuffer: @unchecked Sendable {
        var data = Data()
        var parsedHeader: ParsedHttpHeader? = nil
    }

    private enum HttpParseOutcome {
        case incomplete
        case parsed(ParsedHttpRequest)
        case error(status: Int, code: String, detail: String)
    }

    private func tryParseHttpRequest(from state: HttpConnectionBuffer) -> HttpParseOutcome {
        if state.parsedHeader == nil {
            let headerSep = Data([13, 10, 13, 10]) // "\r\n\r\n"
            guard let sepRange = state.data.range(of: headerSep) else {
                if state.data.count > Self.maxHeaderBytes {
                    return .error(status: 400, code: "headers_too_large", detail: "HTTP header block exceeds 64 KiB limit")
                }
                return .incomplete
            }
            if sepRange.lowerBound > Self.maxHeaderBytes {
                return .error(status: 400, code: "headers_too_large", detail: "HTTP header block exceeds 64 KiB limit")
            }

            let headerData = state.data.subdata(in: 0..<sepRange.lowerBound)
            let headerStr = String(decoding: headerData, as: UTF8.self)
            let lines = headerStr.components(separatedBy: "\r\n")
            let reqLine = lines.first ?? "GET /status HTTP/1.1"
            let tokens = reqLine.split(separator: " ")
            let method = tokens.count > 0 ? String(tokens[0]) : "GET"
            let path = tokens.count > 1 ? String(tokens[1]) : "/status"

            var seenContentLength: UInt64?
            var headers: [String: String] = [:]
            for line in lines.dropFirst() {
                if let colon = line.firstIndex(of: ":") {
                    let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                    let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    if k == "transfer-encoding" && !v.isEmpty {
                        return .error(status: 400, code: "unsupported_transfer_encoding", detail: "Transfer-Encoding is not supported; use Content-Length")
                    }
                    if k == "content-length" {
                        guard let parsedLen = UInt64(v) else {
                            return .error(status: 400, code: "invalid_content_length", detail: "Content-Length must be a valid non-negative integer")
                        }
                        if let prev = seenContentLength, prev != parsedLen {
                            return .error(status: 400, code: "conflicting_content_length", detail: "Conflicting Content-Length headers")
                        }
                        if parsedLen > Self.maxBodyBytes {
                            return .error(status: 413, code: "payload_too_large", detail: "Content-Length exceeds 32 MiB limit")
                        }
                        seenContentLength = parsedLen
                    }
                    headers[k] = v
                }
            }

            let contentLengthU64 = seenContentLength ?? 0
            guard let contentLength = Int(exactly: contentLengthU64) else {
                return .error(status: 413, code: "payload_too_large", detail: "Content-Length exceeds addressable limit")
            }
            let bodyStart = sepRange.upperBound
            let (neededTotal, overflow) = bodyStart.addingReportingOverflow(contentLength)
            if overflow {
                return .error(status: 413, code: "payload_too_large", detail: "HTTP frame length overflow")
            }
            state.parsedHeader = ParsedHttpHeader(
                method: method,
                path: path,
                headers: headers,
                contentLength: contentLength,
                bodyStart: bodyStart,
                neededTotal: neededTotal
            )
            if state.data.count < neededTotal {
                state.data.reserveCapacity(min(neededTotal, 1024 * 1024))
            }
        }

        guard let hdr = state.parsedHeader else { return .incomplete }
        if state.data.count < hdr.neededTotal {
            return .incomplete
        }

        let bodyData = hdr.contentLength > 0
            ? state.data.subdata(in: hdr.bodyStart..<hdr.neededTotal)
            : Data()
        if state.data.count == hdr.neededTotal {
            state.data.removeAll(keepingCapacity: true)
        } else {
            state.data = Data(state.data.dropFirst(hdr.neededTotal))
        }
        state.parsedHeader = nil

        let isBinary = (hdr.headers["content-type"] ?? "").lowercased().contains("octet-stream")
        let bodyObj = (hdr.contentLength > 0 && !isBinary)
            ? ((try? JSONSerialization.jsonObject(with: bodyData)) as? [String: Any] ?? [:])
            : [:]

        return .parsed(ParsedHttpRequest(
            method: hdr.method,
            path: hdr.path,
            headers: hdr.headers,
            rawBody: bodyData,
            body: bodyObj
        ))
    }

    private func sendJsonAndClose(_ conn: NWConnection, status: Int, obj: [String: Any]) {
        let respBytes = Self.safeJSONData(obj)
        let header = "HTTP/1.1 \(status) Error\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: \(respBytes.count)\r\n\r\n"
        var packet = Data(header.utf8)
        packet.append(respBytes)
        conn.send(content: packet, completion: .contentProcessed { _ in
            conn.cancel()
        })
    }

    private func serveKeepAliveConnection(_ conn: NWConnection, state: HttpConnectionBuffer) {
        switch tryParseHttpRequest(from: state) {
        case .error(let status, let code, let detail):
            sendJsonAndClose(conn, status: status, obj: ["ok": false, "error": code, "detail": detail])
            return
        case .parsed(let parsed):
            if let forbidden = validateOriginAndHost(headers: parsed.headers) {
                sendJsonAndClose(conn, status: 403, obj: [
                    "ok": false,
                    "error": forbidden.code,
                    "detail": forbidden.detail
                ])
                return
            }
            if !isAuthorizedRequest(headers: parsed.headers) {
                sendJsonAndClose(conn, status: 401, obj: [
                    "ok": false,
                    "error": "unauthorized",
                    "detail": "valid Authorization: Bearer or X-XCLoom-Token header required"
                ])
                return
            }
            let (status, respObj): (Int, [String: Any]) = Thread.isMainThread
                ? self.dispatch(
                    method: parsed.method,
                    path: parsed.path,
                    headers: parsed.headers,
                    rawBody: parsed.rawBody,
                    body: parsed.body
                )
                : DispatchQueue.main.sync {
                    self.dispatch(
                        method: parsed.method,
                        path: parsed.path,
                        headers: parsed.headers,
                        rawBody: parsed.rawBody,
                        body: parsed.body
                    )
                }
            let respBytes = Self.safeJSONData(respObj)
            let header = "HTTP/1.1 \(status) OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: \(respBytes.count)\r\n\r\n"
            var packet = Data(header.utf8)
            packet.append(respBytes)

            conn.send(content: packet, completion: .contentProcessed { [weak self] sendErr in
                guard let self = self, sendErr == nil else {
                    conn.cancel()
                    return
                }
                self.serveKeepAliveConnection(conn, state: state)
            })
            return
        case .incomplete:
            break
        }

        conn.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { [weak self] data, _, isComplete, error in
            guard let self = self, error == nil else {
                conn.cancel()
                return
            }
            if let chunk = data, !chunk.isEmpty {
                state.data.append(chunk)
                self.serveKeepAliveConnection(conn, state: state)
            } else if isComplete {
                conn.cancel()
            }
        }
    }

    private func dispatch(
        method: String,
        path: String,
        headers: [String: String],
        rawBody: Data,
        body: [String: Any]
    ) -> (Int, [String: Any]) {
        if path == "/reload_dylib" || path.hasPrefix("/reload_dylib?") {
            return (409, [
                "ok": false,
                "error": "reload_dylib_requires_target_app_hot_agent",
                "detail": "XCLoomDeviceRunnerUITests runs out-of-process (bundle.ui-testing) and cannot dlopen into the target app's address space. Embed XCLoomDeviceAppHotAgent.swift (XCLoomHotAgent.shared.start()) inside your Debug target app (default port 8790) and direct /reload_dylib to that port."
            ])
        }
        if path == "/status" {
            return (200, [
                "sessionId": "xcloom-1",
                "value": [
                    "ready": true,
                    "runner": "xcloom-device-runner",
                    "xcloomPipelined": true,
                    "inProcessHotReload": false,
                    "activeBundleId": activeBundleId,
                    "os": ["name": "iOS", "version": UIDevice.current.systemVersion]
                ]
            ])
        }
        if path.hasSuffix("/wda/apps/launch") {
            let rawBid = (body["bundleId"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let bid = (rawBid.flatMap { $0.isEmpty ? nil : $0 }) ?? "com.apple.springboard"
            activeBundleId = bid
            activeApp = XCUIApplication(bundleIdentifier: bid)
            if (body["activateOnly"] as? Bool) == true {
                activeApp.activate()
            } else {
                activeApp.launchArguments = (body["arguments"] as? [String]) ?? []
                activeApp.launch()
            }
            return (200, ["value": ["bundleId": bid], "sessionId": "xcloom-1"])
        }
        if path.hasSuffix("/wda/apps/activate") {
            let rawBid = (body["bundleId"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
            let bid = (rawBid.flatMap { $0.isEmpty ? nil : $0 }) ?? "com.apple.springboard"
            activeBundleId = bid
            activeApp = XCUIApplication(bundleIdentifier: bid)
            activeApp.activate()
            return (200, ["value": ["bundleId": bid], "sessionId": "xcloom-1"])
        }
        if path.hasSuffix("/wda/tap") || path.contains("/wda/tap/") {
            guard let x = body["x"] as? Double, let y = body["y"] as? Double, x.isFinite, y.isFinite else {
                return (400, ["value": ["error": "invalid argument", "message": "tap requires numeric x and y"], "sessionId": "xcloom-1"])
            }
            tapCoordinate(x: x, y: y)
            return (200, ["value": NSNull(), "sessionId": "xcloom-1"])
        }
        if path.hasSuffix("/wda/dragfromtoforduration") {
            guard let fromX = body["fromX"] as? Double, let fromY = body["fromY"] as? Double,
                  let toX = body["toX"] as? Double, let toY = body["toY"] as? Double,
                  fromX.isFinite, fromY.isFinite, toX.isFinite, toY.isFinite else {
                return (400, ["value": ["error": "invalid argument", "message": "drag requires numeric fromX, fromY, toX and toY"], "sessionId": "xcloom-1"])
            }
            let rawDur = (body["duration"] as? Double) ?? 0.35
            dragCoordinate(
                fromX: fromX,
                fromY: fromY,
                toX: toX,
                toY: toY,
                duration: rawDur.isFinite ? rawDur : 0.35
            )
            return (200, ["value": NSNull(), "sessionId": "xcloom-1"])
        }
        if path.hasSuffix("/wda/keys") {
            let chars = (body["value"] as? [String])?.joined() ?? ""
            activeApp.typeText(chars)
            return (200, ["value": NSNull(), "sessionId": "xcloom-1"])
        }
        if path == "/xcloom/tree" || path.hasPrefix("/source") {
            let snap: XCUIElementSnapshot
            do {
                snap = try activeApp.snapshot()
            } catch {
                // No snapshot means no tree: report the failure instead of an empty Application node.
                let detail = "XCUIApplication.snapshot() failed: \(error)"
                if path == "/xcloom/tree" {
                    return (503, ["ok": false, "error": "snapshot_failed", "detail": detail])
                }
                return (503, [
                    "value": ["error": "snapshot_failed", "message": detail],
                    "sessionId": "xcloom-1"
                ])
            }
            let vp = resolveActiveViewport(appSnap: snap)
            let serialized = serializeSnapshot(snap, depth: 0, rootViewport: vp)
            if path == "/xcloom/tree" {
                var treeOut = serialized
                treeOut["ok"] = true
                return (200, treeOut)
            }
            return (200, ["value": serialized, "sessionId": "xcloom-1"])
        }
        if path == "/xcloom/screenshot" || path == "/screenshot" {
            let png = captureActiveScreenshotPng()
            let vp = resolveActiveViewport(appSnap: nil)
            let vpBounds = Self.isFiniteRect(vp.bounds) ? vp.bounds : .zero
            var resp: [String: Any] = [
                "ok": true,
                "value": png.base64EncodedString(),
                "sessionId": "xcloom-1",
                "viewport": [
                    "width": Self.finiteDouble(vpBounds.size.width),
                    "height": Self.finiteDouble(vpBounds.size.height)
                ]
            ]
            if let hClass = vp.horizontalSizeClass {
                resp["horizontalSizeClass"] = hClass
            }
            return (200, resp)
        }
        if path == "/xcloom/act" {
            let op = (body["op"] as? String) ?? "tap"
            // Every branch either performs the action or answers ok:false; nothing falls through
            // to the success reply below without having run.
            switch op {
            case "tap":
                guard let x = body["x"] as? Double, let y = body["y"] as? Double, x.isFinite, y.isFinite else {
                    return (422, [
                        "ok": false,
                        "error": "selector_unresolved",
                        "target": (body["target"] as? String) ?? "",
                        "detail": "tap needs numeric x,y; the selector did not resolve to a point, nothing was tapped"
                    ])
                }
                tapCoordinate(x: x, y: y)
            case "swipe":
                guard let fromX = body["x"] as? Double, let fromY = body["y"] as? Double,
                      let toX = body["toX"] as? Double, let toY = body["toY"] as? Double,
                      fromX.isFinite, fromY.isFinite, toX.isFinite, toY.isFinite else {
                    return (422, [
                        "ok": false,
                        "error": "swipe_coordinates_missing",
                        "detail": "swipe needs numeric x, y, toX and toY; nothing was swiped"
                    ])
                }
                let rawDur = (body["duration"] as? Double) ?? 0.3
                dragCoordinate(
                    fromX: fromX,
                    fromY: fromY,
                    toX: toX,
                    toY: toY,
                    duration: rawDur.isFinite ? rawDur : 0.3
                )
            case "type":
                guard let txt = body["text"] as? String else {
                    return (422, ["ok": false, "error": "text_missing", "detail": "type needs a text string"])
                }
                activeApp.typeText(txt)
            case "press_button":
                guard (body["button"] as? String) == "home" else {
                    return (400, [
                        "ok": false,
                        "error": "unsupported_button",
                        "detail": "press_button supports only button=home"
                    ])
                }
                XCUIDevice.shared.press(.home)
            case "tree":
                break
            default:
                return (400, ["ok": false, "error": "unsupported_op", "detail": "unsupported op '\(op)'"])
            }
            spinMainRunloopOnce()
            let wantsTree = (op == "tree") || ((body["returnTree"] as? Bool) != false)
            var postSnap: XCUIElementSnapshot? = nil
            var treeError: String? = nil
            if wantsTree {
                do {
                    postSnap = try activeApp.snapshot()
                } catch {
                    let detail = "XCUIApplication.snapshot() failed: \(error)"
                    if op == "tree" {
                        return (503, ["ok": false, "error": "snapshot_failed", "detail": detail])
                    }
                    treeError = detail
                }
            }
            let vp = resolveActiveViewport(appSnap: postSnap)
            let vpBounds = Self.isFiniteRect(vp.bounds) ? vp.bounds : .zero
            // No settle time, memory or frame-rate fields: this out-of-process runner cannot
            // measure them for the app under test (the in-app XCLoomHotAgent reports them).
            var out: [String: Any] = [
                "ok": true,
                "detail": "executed \(op) via XCLoomDeviceRunner",
                "viewport": [
                    "width": Self.finiteDouble(vpBounds.size.width),
                    "height": Self.finiteDouble(vpBounds.size.height)
                ]
            ]
            if let hClass = vp.horizontalSizeClass {
                out["horizontalSizeClass"] = hClass
            }
            if let snap = postSnap {
                out["tree"] = serializeSnapshot(snap, depth: 0, rootViewport: vp)
            } else if let treeErr = treeError {
                out["tree_error"] = treeErr
            }
            if (body["includeScreenshot"] as? Bool) == true {
                let png = captureActiveScreenshotPng()
                out["screenshot_png_base64"] = png.base64EncodedString()
            }
            return (200, out)
        }
        return (404, ["error": "unknown_endpoint"])
    }
}
